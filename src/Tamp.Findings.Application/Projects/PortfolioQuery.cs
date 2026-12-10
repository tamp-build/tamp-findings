using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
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
    /// The most missing or stale statuses one page view re-derives itself, serially. Normally
    /// there are none — the writers and the worker keep the rows current. The budget is for the
    /// window after a deploy or an estate-wide edit, before the worker has got round: a project
    /// evaluation is ~50 ms of CPU, the API pod has ONE core, and TFND-303 showed that doing the
    /// whole estate inside a request (in parallel or not) is exactly the slow page this replaces.
    /// Everything over the budget is queued for the worker, which works through it serially.
    /// </summary>
    public const int LiveBudget = 3;

    /// <summary>The blocking reason a project shows while its first status is still queued.</summary>
    public const string PendingReason = "status not computed yet — it is being filled in in the background";

    private readonly FindingsDbContext _db;
    private readonly ProjectStatusService _status;
    private readonly ProjectStatusFingerprints _fingerprints;
    private readonly ProjectStatusRefreshQueue _queue;
    private readonly ProjectTrendQuery _trends;
    private readonly ILogger<PortfolioQuery> _log;

    public PortfolioQuery(FindingsDbContext db, ProjectStatusService status, ProjectStatusFingerprints fingerprints,
        ProjectStatusRefreshQueue queue, ProjectTrendQuery trends, ILogger<PortfolioQuery> log)
    {
        _db = db;
        _status = status;
        _fingerprints = fingerprints;
        _queue = queue;
        _trends = trends;
        _log = log;
    }

    /// <summary>
    /// Every project the reader may see, scored (TFND-133).
    ///
    /// The visible set is required rather than optional. An optional one
    /// defaults to "no filter" when a caller forgets, and on the screen that
    /// lists every project in the estate that is the whole defect.
    ///
    /// Scores and verdicts are READ, not computed (TFND-304): each project's
    /// <see cref="StoredProjectStatus"/> is stored by the same evaluation that serves
    /// build-evaluation, whenever an input to it changes. This used to score and
    /// gate every project on every load — about 50 ms each, 3.3 s for 68 — and
    /// worst-first ordering needs every score, so paging could not help.
    ///
    /// A project with no stored row, or whose row predates a configuration change
    /// (its <see cref="StoredProjectStatus.InputsFingerprint"/> no longer matches), is
    /// evaluated live, stored and served — up to <see cref="LiveBudget"/> of them per load,
    /// serially. The rest are queued for the worker: a stale row is served as it stands
    /// meanwhile, a missing one as pending. The page never recomputes the estate, which is
    /// what made it slow (and, done in parallel on one core, slower — TFND-303).
    /// </summary>
    public async Task<IReadOnlyList<PortfolioRow>> LoadAsync(
        VisibleSet visible, CancellationToken ct = default)
    {
        if (visible.IsEmpty) return [];

        var candidates = await (
            from p in _db.Projects.AsNoTracking()
            join c in _db.Clients.AsNoTracking() on p.ClientId equals c.Id
            orderby c.Name, p.Name
            select new { p.Id, p.Name, ClientName = c.Name, p.ClientId })
            .ToArrayAsync(ct);

        var projects = candidates
            .Where(p => visible.CanSeeProject(p.ClientId, p.Id))
            .ToArray();
        if (projects.Length == 0) return [];

        var ids = projects.Select(p => p.Id).ToArray();
        var stored = await _db.ProjectStatuses.AsNoTracking()
            .Where(s => ids.Contains(s.ProjectId))
            .ToDictionaryAsync(s => s.ProjectId, ct);
        var current = await _fingerprints.ForProjectsAsync(ids, ct);

        // Missing rows first (there is no answer at all for those), then stale ones.
        var misses = ids
            .Where(id => !(stored.TryGetValue(id, out var row) && row.InputsFingerprint.Length > 0
                && current.TryGetValue(id, out var fp) && row.InputsFingerprint == fp))
            .OrderBy(id => stored.ContainsKey(id))
            .ToArray();
        foreach (var id in misses.Take(LiveBudget))
            if (await RederiveAsync(id, ct) is { } fresh) stored[id] = fresh;
        // Over the budget: queued for the worker. A stale row is served as it stands meanwhile —
        // it is the verdict its inputs gave when it was computed, minutes old at most — and a
        // missing one shows as pending.
        foreach (var id in misses.Skip(LiveBudget)) _queue.Project(id);

        // The same dated, time-windowed trend the hub draws (TFND-269), for every project in
        // one batch, read under the policy each project's status was computed with.
        var trends = await _trends.LoadManyAsync(
            stored.Values.Where(s => s.Verdict != ProjectStatusVerdict.NoBuilds && s.PolicyName.Length > 0)
                .ToDictionary(s => s.ProjectId, s => s.PolicyName), ct: ct);

        var now = DateTimeOffset.UtcNow;
        var rows = new List<PortfolioRow>(projects.Length);
        foreach (var project in projects)
        {
            if (!stored.TryGetValue(project.Id, out var status))
            {
                // Queued above; the worker is filling it in. Unknown, not clean — and not "never
                // scanned" either, so it says which.
                rows.Add(new PortfolioRow(
                    project.Id, project.Name, project.ClientName,
                    Score: null, Band: null, Gates: null, LastBuild: null,
                    Blocking: [PendingReason], Trend: null));
                continue;
            }

            var gates = ProjectStatusService.Evaluation(status);
            if (gates is null || status.LastBuildAt is not { } lastBuild)
            {
                // Never scanned at all. Not a zero score — an absence.
                rows.Add(new PortfolioRow(
                    project.Id, project.Name, project.ClientName,
                    Score: null, Band: null, Gates: null, LastBuild: null,
                    Blocking: ["never ingested a canonical build"], Trend: null));
                continue;
            }

            rows.Add(new PortfolioRow(
                project.Id, project.Name, project.ClientName,
                status.Score, status.Band, gates, lastBuild,
                BlockingReasons(gates, lastBuild, now), trends.GetValueOrDefault(project.Id)));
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
    /// A missing or stale row: evaluate now, keep it, serve it. Null when the project was deleted
    /// mid-load.
    /// </summary>
    private async Task<StoredProjectStatus?> RederiveAsync(Guid id, CancellationToken ct)
    {
        var row = await _status.EvaluateAsync(id, ct);
        if (row is null) return null;
        try
        {
            await _status.StoreAsync(row, ct);
            // The trend's snapshots may be stale for the same reason the row was (a policy
            // change), so this project gets the bounded backfill the portfolio used to run for
            // every project on every load.
            if (row.Verdict != ProjectStatusVerdict.NoBuilds && row.PolicyName.Length > 0)
                await _trends.LoadAsync(id, coverage: false, policyName: row.PolicyName, ct: ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The answer is still right for this load; the next load (or the worker) retries
            // the write.
            _log.LogWarning(ex, "Portfolio could not store the status it computed for {ProjectId}.", id);
        }
        return row;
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
