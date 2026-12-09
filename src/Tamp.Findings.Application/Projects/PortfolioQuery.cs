using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// The security lead's weekly question: which project is worst right now.
///
/// Ordering is WORST-POSTURE-FIRST, and staleness is a first-class blocking
/// reason — "a project with a green score and no recent scan is not healthy".
/// A portfolio sorted by score alone would put the project nobody has scanned
/// in months at the top of the healthy list.
/// </summary>
public sealed class PortfolioQuery
{
    /// <summary>
    /// How long a project can go without a canonical build before that is
    /// itself the finding. Thirty days is the design's example ("no canonical
    /// build in 41 days"); it is a judgement call and belongs in instance
    /// settings when TFND-113 lands.
    /// </summary>
    public static readonly TimeSpan StaleAfter = TimeSpan.FromDays(30);

    private readonly FindingsDbContext _db;
    private readonly RiskInputsBuilder _inputs;
    private readonly Risk.ScoringPolicyResolver _scoring;
    private readonly ProjectTrendQuery _trends;

    public PortfolioQuery(FindingsDbContext db, RiskInputsBuilder inputs, Risk.ScoringPolicyResolver scoring,
        ProjectTrendQuery trends)
    {
        _db = db;
        _inputs = inputs;
        _scoring = scoring;
        _trends = trends;
    }

    /// <summary>
    /// Every project the reader may see, scored (TFND-133).
    ///
    /// The visible set is required rather than optional. An optional one
    /// defaults to "no filter" when a caller forgets, and on the screen that
    /// lists every project in the estate that is the whole defect.
    /// </summary>
    public async Task<IReadOnlyList<PortfolioRow>> LoadAsync(
        VisibleSet visible, CancellationToken ct = default)
    {
        if (visible.IsEmpty) return [];

        var candidates = await (
            from p in _db.Projects.AsNoTracking()
            join c in _db.Clients.AsNoTracking() on p.ClientId equals c.Id
            orderby c.Name, p.Name
            select new
            {
                p.Id, p.Name, ClientName = c.Name, p.ClientId, p.RiskPolicyId, p.GatesConfig,
            })
            .ToArrayAsync(ct);

        var projects = candidates
            .Where(p => visible.CanSeeProject(p.ClientId, p.Id))
            .ToArray();


        var rows = new List<PortfolioRow>(projects.Length);
        var now = DateTimeOffset.UtcNow;

        foreach (var project in projects)
        {
            // Latest build per project. One query per project is honest about
            // what this screen costs — it scores every project in the estate —
            // and the alternative, one giant join, would still do the same
            // scoring work while being far harder to read.
            // A build that counts (TFND-299): telemetry alone is not a build.
            var latest = await _db.ComponentVersions.AsNoTracking()
                .Evidenced()
                .Where(cv => cv.ProjectId == project.Id)
                .OrderByDescending(cv => cv.CreatedAt)
                .FirstOrDefaultAsync(ct);

            if (latest is null)
            {
                // Never scanned at all. Not a zero score — an absence.
                rows.Add(new PortfolioRow(
                    project.Id, project.Name, project.ClientName,
                    Score: null, Band: null, Gates: null, LastBuild: null,
                    Blocking: ["never ingested a build"], Trend: null));
                continue;
            }

            // Config AND name: the trend reuses only snapshots scored under this policy's name.
            var resolved = await _scoring.ForProjectAsync(project.Id, ct);
            var config = resolved.Config;

            var ids = await _db.ComponentVersions.AsNoTracking()
                .Where(cv => cv.CommitSha == latest.CommitSha
                             && cv.ProjectId == project.Id)
                .Select(cv => cv.Id)
                .ToArrayAsync(ct);

            var inputs = await _inputs.BuildAsync(ids, config, project.Id, ct);
            var result = RiskScorer.Compute(config, inputs);
            var gates = GateEvaluator.Evaluate(
                project.GatesConfig ?? new ProjectGatesConfig(), inputs, result.Score, prior: null, priorScore: null);

            // The same dated, time-windowed trend the hub draws (TFND-269).
            var trend = await _trends.LoadAsync(project.Id, coverage: false, policyName: resolved.Name, ct: ct);

            rows.Add(new PortfolioRow(
                project.Id, project.Name, project.ClientName,
                result.Score, result.Band, gates, latest.CreatedAt,
                BlockingReasons(gates, latest.CreatedAt, now), trend));
        }

        // Worst first. Never-scanned outranks everything with a score, because
        // an unmeasured project is not a healthy one — it is an unanswered
        // question, and the design puts it above a merely bad score.
        return rows
            .OrderByDescending(r => r.Ship == ShipState.NoScan)
            .ThenByDescending(r => r.Ship == ShipState.Blocked)
            .ThenByDescending(r => r.Score ?? 0)
            .ToArray();
    }

    /// <summary>
    /// Named in prose, because "3 blocking" tells a security lead nothing they
    /// can act on. Staleness sits alongside the gate failures rather than in a
    /// separate column: it blocks for the same reason they do.
    /// </summary>
    private static IReadOnlyList<string> BlockingReasons(
        GateEvaluation gates, DateTimeOffset lastBuild, DateTimeOffset now)
    {
        var reasons = new List<string>();

        foreach (var gate in gates.Results.Where(r => r.Blocks))
        {
            reasons.Add(gate.Verdict == GateVerdict.Unknown
                ? $"{gate.Key} unanswered — {gate.Observed}"
                : gate.Observed);
        }

        var age = now - lastBuild;
        if (age > StaleAfter) reasons.Add($"no canonical build in {(int)age.TotalDays} days");

        return reasons;
    }
}

public enum ShipState { Clear, Blocked, NoScan }

public sealed record PortfolioRow(
    Guid ProjectId,
    string ProjectName,
    string ClientName,
    double? Score,
    string? Band,
    GateEvaluation? Gates,
    DateTimeOffset? LastBuild,
    IReadOnlyList<string> Blocking,
    // The canonical commits in the trend window (CommitHistory.DefaultWindow),
    // OLDEST first, dated (TFND-269). Null when the project never ingested a
    // build. Points with no score yet (over the backfill budget) are kept —
    // they are commits — and the portfolio plots the scored ones.
    ProjectTrend? Trend)
{
    /// <summary>The scored points, oldest first.</summary>
    public IReadOnlyList<ProjectTrendPoint> Scored =>
        Trend?.Points.Where(p => p.Score is not null).ToArray() ?? [];

    /// <summary>
    /// Signed change across the trend window (last − first scored commit).
    /// Lower is better, so a negative delta is an improvement. Null when there
    /// are not two points to compare.
    /// </summary>
    public double? TrendDelta => Scored is { Count: >= 2 } s ? s[^1].Score - s[0].Score : null;

    /// <summary>
    /// Three states, matching the project hub's verdict chip. Derived rather
    /// than stored so the two screens cannot disagree about the same project.
    /// </summary>
    public ShipState Ship =>
        Gates is null ? ShipState.NoScan
        : Blocking.Count > 0 ? ShipState.Blocked
        : ShipState.Clear;

    public bool IsStale => LastBuild is { } at && DateTimeOffset.UtcNow - at > PortfolioQuery.StaleAfter;
}
