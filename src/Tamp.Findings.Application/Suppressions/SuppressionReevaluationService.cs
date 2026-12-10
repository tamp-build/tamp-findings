using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Suppressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Suppressions;

/// <summary>What a re-evaluation changed.</summary>
public sealed record ReevaluationResult(int Suppressed, int Reopened, IReadOnlyList<Guid> ProjectsChanged)
{
    public static ReevaluationResult None { get; } = new(0, 0, []);
}

/// <summary>
/// Apply the current suppression pool to findings that ALREADY exist, in both directions
/// (TFND-314).
///
/// Until this, only ingest applied a suppression: a rule-scoped one authored on Tuesday changed
/// nothing until each affected project next built, so 581 findings that 18 fresh RuleOnFile rows
/// covered on the lab stayed Open and counted. The expiry sweep only ever moves findings the other
/// way. This closes that gap for suppression sets — attaching, editing or re-confirming one
/// suppresses what it now covers at once; detaching one reopens what it covered — and, since
/// TFND-315, for a plain suppression being authored or withdrawn (<see cref="ReevaluateForAsync"/>).
///
/// The decision is the SAME one ingest makes: <see cref="SuppressionMatcher"/> over the loaded
/// <see cref="SuppressionPool"/>, plus the triage verdicts (TFND-278) that also hold a finding
/// Suppressed. Accepted and Fixed rows are never touched: Accepted is a signed risk decision,
/// Fixed is not present.
///
/// Every build's rows, not just the newest — the expiry sweep reopens across every build, so a
/// re-evaluation that only touched the newest would leave the two disagreeing about older ones.
/// The rule-id filter is what keeps that affordable: a set names its rules, so only those rows load.
///
/// Afterwards each changed project's newest affected build is re-frozen and its stored status
/// re-derived (TFND-176 / TFND-304), ONE PROJECT AT A TIME: the lab pod has one core, and scoring
/// in parallel there was reverted once already (TFND-303).
/// </summary>
public sealed class SuppressionReevaluationService(
    FindingsDbContext db,
    AuditLog audit,
    Projects.ScoreSnapshotService snapshots,
    Projects.ProjectStatusService status,
    ILogger<SuppressionReevaluationService> log)
{
    private const int Chunk = 1000;

    /// <param name="projectIds">The projects whose findings may have changed.</param>
    /// <param name="ruleIds">Only findings of these rules; null re-evaluates every rule (costly — prefer naming them).</param>
    /// <param name="cause">What prompted it, for the audit entry: "suppression set "X" attached".</param>
    public async Task<ReevaluationResult> ReevaluateAsync(
        IReadOnlyCollection<Guid> projectIds, IReadOnlyCollection<string>? ruleIds, string cause,
        CancellationToken ct = default)
    {
        var ids = projectIds.Distinct().ToArray();
        if (ids.Length == 0 || ruleIds is { Count: 0 }) return ReevaluationResult.None;
        var rules = ruleIds?.Distinct(StringComparer.Ordinal).ToArray();

        var clients = await db.Projects.AsNoTracking()
            .Where(p => ids.Contains(p.Id))
            .ToDictionaryAsync(p => p.Id, p => p.ClientId, ct);
        if (clients.Count == 0) return ReevaluationResult.None;

        var now = DateTimeOffset.UtcNow;
        var pool = await SuppressionPools.LoadAsync(db, now, ct: ct);
        var dismissed = await Triage.TriageCoverage.DismissedAsync(db, ids, now, ct);

        var q = from f in db.Findings.AsNoTracking()
                join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
                where ids.Contains(cv.ProjectId)
                      && (f.Status == FindingStatus.Open || f.Status == FindingStatus.Suppressed)
                select new { f, cv.ProjectId, cv.CommitSha, cv.CreatedAt };
        if (rules is not null) q = q.Where(r => rules.Contains(r.f.RuleId));
        var rows = await q
            .Select(r => new
            {
                r.f.Id, r.f.Scanner, r.f.RuleId, r.f.FilePath, r.f.Severity, r.f.SubCategory, r.f.Hash, r.f.Status,
                r.ProjectId, r.CommitSha, r.CreatedAt,
            })
            .ToListAsync(ct);

        var toSuppress = new List<Guid>();
        var toOpen = new List<Guid>();
        var perProject = new Dictionary<Guid, Tally>();
        foreach (var r in rows)
        {
            if (!clients.TryGetValue(r.ProjectId, out var clientId)) continue;
            var target = new SuppressionTarget(clientId, r.ProjectId);
            var covered = dismissed.Contains((r.ProjectId, r.Scanner, r.RuleId, r.Hash))
                || SuppressionMatcher.AnyCovers(pool, target,
                    new FindingFacts(r.Id, r.Scanner, r.RuleId, r.FilePath, r.Severity, r.SubCategory), now);
            var next = covered ? FindingStatus.Suppressed : FindingStatus.Open;
            if (next == r.Status) continue;

            (next == FindingStatus.Suppressed ? toSuppress : toOpen).Add(r.Id);
            if (!perProject.TryGetValue(r.ProjectId, out var tally)) perProject[r.ProjectId] = tally = new Tally();
            tally.Builds.Add((r.CommitSha, r.CreatedAt));
            if (next == FindingStatus.Suppressed) tally.Suppressed++;
            else tally.Reopened++;
        }

        if (perProject.Count == 0) return ReevaluationResult.None;

        // One transaction for the status writes and the audit entries that describe them, so the
        // log and the state cannot part. Set-based updates rather than tracked entities: a set
        // attached to a client can touch tens of thousands of rows across every retained build.
        // The status guard means a row an ingest moved meanwhile is left as the ingest decided.
        var own = db.Database.CurrentTransaction is null;
        await using var tx = own ? await db.Database.BeginTransactionAsync(ct) : null;
        foreach (var chunk in toSuppress.Chunk(Chunk))
            await db.Findings.Where(f => chunk.Contains(f.Id) && f.Status == FindingStatus.Open)
                .ExecuteUpdateAsync(s => s.SetProperty(f => f.Status, FindingStatus.Suppressed), ct);
        foreach (var chunk in toOpen.Chunk(Chunk))
            await db.Findings.Where(f => chunk.Contains(f.Id) && f.Status == FindingStatus.Suppressed)
                .ExecuteUpdateAsync(s => s.SetProperty(f => f.Status, FindingStatus.Open), ct);

        foreach (var (projectId, tally) in perProject)
        {
            // Risk class: it moves the score and can flip a gate with nobody touching the project.
            audit.RecordSystem(
                AuditActions.FindingsSuppressionReevaluated,
                AuditClass.Risk,
                ScopeTarget.Project(clients[projectId], projectId),
                subjectId: projectId,
                subjectKind: nameof(Project),
                detail: $"{cause}: {tally.Suppressed} finding row(s) suppressed, {tally.Reopened} reopened");
        }
        await db.SaveChangesAsync(ct);
        if (tx is not null) await tx.CommitAsync(ct);

        // Re-freeze each project's newest affected build and re-derive its stored status, one
        // project at a time (see the class comment). A project whose affected rows sit only on
        // builds with no commit sha gets no snapshot, but its verdict may still have moved.
        foreach (var (projectId, tally) in perProject)
        {
            var withSha = tally.Builds.Where(b => b.Sha is not null).ToList();
            if (withSha.Count > 0) await snapshots.RecordForCommitAsync(projectId, withSha.MaxBy(b => b.At).Sha!, ct);
            else await status.ProjectChangedAsync(projectId, ct);
        }

        var suppressed = perProject.Values.Sum(t => t.Suppressed);
        var reopened = perProject.Values.Sum(t => t.Reopened);
        log.LogInformation(
            "Suppression re-evaluation ({Cause}): {Suppressed} suppressed, {Reopened} reopened across {Projects} project(s).",
            cause, suppressed, reopened, perProject.Count);
        return new ReevaluationResult(suppressed, reopened, perProject.Keys.ToList());
    }

    /// <summary>
    /// Apply one plain suppression being authored or withdrawn to the findings that already exist
    /// (TFND-315).
    ///
    /// <c>POST /suppressions</c> stored and audited the row and changed nothing else: on the lab, 18
    /// RuleOnFile rows covering 581 findings left every one of them Open and the score where it was,
    /// until each project happened to build again. Withdrawal used to run the whole instance-wide
    /// expiry sweep to reopen; this scopes it to what the one row could have reached, and in both
    /// directions, so a finding something else still covers (another suppression, a set, a triage
    /// verdict) stays Suppressed — the pool decides, never "this row went away".
    ///
    /// Reach is the row's own tenancy, the same predicate <see cref="SuppressionMatcher"/> applies:
    /// its project; every project of its client when it names no project; every project on the
    /// instance for a legacy row with neither (TFND-132 — only legacy rows look like that, the create
    /// path refuses it now). A SingleFinding row reaches its finding's project. The rule-id filter is
    /// the row's rule (or the finding's), which keeps even the instance-wide case to a handful of rows.
    /// </summary>
    /// <param name="suppression">The row, already committed in its new state (active, or expired).</param>
    /// <param name="happened">What happened to it, for the audit entry: "authored", "withdrawn".</param>
    public async Task<ReevaluationResult> ReevaluateForAsync(
        Suppression suppression, string happened, CancellationToken ct = default)
    {
        var (projects, rules, what) = await ReachOfAsync(suppression, ct);
        if (projects.Count == 0) return ReevaluationResult.None;
        return await ReevaluateAsync(projects, rules, $"{suppression.Scope} suppression {happened} ({what})", ct);
    }

    private async Task<(IReadOnlyList<Guid> Projects, IReadOnlyList<string> Rules, string What)> ReachOfAsync(
        Suppression s, CancellationToken ct)
    {
        if (s.Scope == SuppressionScope.SingleFinding)
        {
            if (s.FindingId is not { } findingId) return ([], [], "");
            var row = await (
                from f in db.Findings.AsNoTracking()
                join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
                where f.Id == findingId
                select new { cv.ProjectId, f.RuleId }).FirstOrDefaultAsync(ct);
            return row is null ? ([], [], "") : ([row.ProjectId], [row.RuleId], $"finding {findingId}, {row.RuleId}");
        }

        // An unknown scope matches nothing (see the matcher's default arm), so it reaches nothing.
        if (s.Scope is not (SuppressionScope.RuleOnFile or SuppressionScope.RuleEverywhere)
            || string.IsNullOrWhiteSpace(s.RuleId))
            return ([], [], "");

        IReadOnlyList<Guid> projects = s.ProjectId is { } p
            ? [p]
            : s.ClientId is { } c
                ? await db.Projects.AsNoTracking().Where(x => x.ClientId == c).Select(x => x.Id).ToListAsync(ct)
                : await db.Projects.AsNoTracking().Select(x => x.Id).ToListAsync(ct);
        var what = s.Scope == SuppressionScope.RuleOnFile ? $"{s.RuleId} on {s.FilePath}" : s.RuleId!;
        return (projects, [s.RuleId!], what);
    }

    private sealed class Tally
    {
        public int Suppressed;
        public int Reopened;
        public readonly List<(string? Sha, DateTimeOffset At)> Builds = [];
    }
}
