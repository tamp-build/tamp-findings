using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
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

    /// <summary>
    /// How many projects are scored at once (TFND-303). Each project is a chain of sequential
    /// round trips (latest build, policy, ids, risk inputs, trend), so the screen is
    /// latency-bound: 68 projects × ~50 ms ran 3.3 s serially. Eight puts that near 0.4 s,
    /// comfortably under the 1 s target, while one page view holds at most nine pooled
    /// connections (eight workers plus the caller's) — so a handful of people opening the
    /// portfolio at once stay well inside Postgres's default max_connections of 100, which the
    /// Npgsql pool shares with ingest and the background workers. Sixteen was faster again on
    /// a local database (60 projects: 210 ms at 8, 143 ms at 16) but doubles that footprint
    /// for a gain the target does not need. The lasting fix is not scoring on read (TFND-304).
    /// </summary>
    public const int MaxParallelism = 8;

    private readonly FindingsDbContext _db;
    private readonly IServiceScopeFactory _scopes;

    public PortfolioQuery(FindingsDbContext db, IServiceScopeFactory scopes)
    {
        _db = db;
        _scopes = scopes;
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
            select new ProjectCandidate(p.Id, p.Name, c.Name, p.ClientId, p.GatesConfig))
            .ToArrayAsync(ct);

        var projects = candidates
            .Where(p => visible.CanSeeProject(p.ClientId, p.Id))
            .ToArray();

        var now = DateTimeOffset.UtcNow;

        // Scored concurrently (TFND-303), each project in its OWN DI scope: a DbContext — and
        // every scoped service built on one (the policy resolver, the inputs builder, the
        // trend query and its snapshot backfill) — is not safe to share between concurrent
        // operations, so a worker never touches _db or the caller's scope. Each result lands
        // in the slot of the project it scored, so the rows reach the sort below in exactly
        // the client/project order the serial loop produced, and the (stable) sort returns
        // the same ordering it always did.
        var rows = new PortfolioRow[projects.Length];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, projects.Length),
            new ParallelOptions { MaxDegreeOfParallelism = MaxParallelism, CancellationToken = ct },
            async (i, token) =>
            {
                await using var scope = _scopes.CreateAsyncScope();
                rows[i] = await ScoreAsync(scope.ServiceProvider, projects[i], now, token);
            });

        // Worst first. Never-scanned outranks everything with a score, because
        // an unmeasured project is not a healthy one — it is an unanswered
        // question, and the design puts it above a merely bad score.
        return rows
            .OrderByDescending(r => r.Ship == ShipState.NoScan)
            .ThenByDescending(r => r.Ship == ShipState.Blocked)
            .ThenByDescending(r => r.Score ?? 0)
            .ToArray();
    }

    private sealed record ProjectCandidate(Guid Id, string Name, string ClientName, Guid ClientId,
        ProjectGatesConfig? GatesConfig);

    /// <summary>One project's row, using only services resolved from <paramref name="sp"/>.</summary>
    private static async Task<PortfolioRow> ScoreAsync(
        IServiceProvider sp, ProjectCandidate project, DateTimeOffset now, CancellationToken ct)
    {
        var db = sp.GetRequiredService<FindingsDbContext>();

        // Latest build per project. One query per project is honest about
        // what this screen costs — it scores every project in the estate —
        // and the alternative, one giant join, would still do the same
        // scoring work while being far harder to read.
        // A build that counts (TFND-299): telemetry alone is not a build.
        var latest = await db.ComponentVersions.AsNoTracking()
            .Evidenced()
            .Where(cv => cv.ProjectId == project.Id)
            .OrderByDescending(cv => cv.CreatedAt)
            .FirstOrDefaultAsync(ct);

        if (latest is null)
        {
            // Never scanned at all. Not a zero score — an absence.
            return new PortfolioRow(
                project.Id, project.Name, project.ClientName,
                Score: null, Band: null, Gates: null, LastBuild: null,
                Blocking: ["never ingested a build"], Trend: null);
        }

        // Config AND name: the trend reuses only snapshots scored under this policy's name.
        var resolved = await sp.GetRequiredService<Risk.ScoringPolicyResolver>().ForProjectAsync(project.Id, ct);
        var config = resolved.Config;

        var ids = await db.ComponentVersions.AsNoTracking()
            .Where(cv => cv.CommitSha == latest.CommitSha
                         && cv.ProjectId == project.Id)
            .Select(cv => cv.Id)
            .ToArrayAsync(ct);

        var inputs = await sp.GetRequiredService<RiskInputsBuilder>().BuildAsync(ids, config, project.Id, ct);
        var result = RiskScorer.Compute(config, inputs);
        var gates = GateEvaluator.Evaluate(
            project.GatesConfig ?? new ProjectGatesConfig(), inputs, result.Score, prior: null, priorScore: null);

        // The same dated, time-windowed trend the hub draws (TFND-269).
        var trend = await sp.GetRequiredService<ProjectTrendQuery>()
            .LoadAsync(project.Id, coverage: false, policyName: resolved.Name, ct: ct);

        return new PortfolioRow(
            project.Id, project.Name, project.ClientName,
            result.Score, result.Band, gates, latest.CreatedAt,
            BlockingReasons(gates, latest.CreatedAt, now), trend);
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
