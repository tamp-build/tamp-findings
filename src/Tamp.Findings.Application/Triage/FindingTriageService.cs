using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Suppressions;
using Tamp.Findings.Domain.Triage;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Triage;

/// <summary>A finding's stable identity within a project (TFND-278).</summary>
public sealed record TriageKey(ScannerKind Scanner, string RuleId, string Hash);

/// <summary>One finding of the viewed build, with its history and its triage verdict.</summary>
public sealed record TriageRow(
    Guid FindingId, TriageKey Key, Severity Severity, string Title, string? Description,
    string? FilePath, int? Line, string? Snippet, FindingStatus Status,
    // Where the scanner says the finding came from (SecretProvenance), when it says.
    string? IntroducedInCommit, string? ScanMode,
    string? Permalink,
    DateTimeOffset FirstSeenAt, string? FirstSeenCommit, int SeenInCommits,
    TriageState State, string? Reason, string? SetBy, DateTimeOffset? SetAt, DateTimeOffset? DueAt,
    bool Dismissed,
    // TFND-277: an earlier verdict on the same rule in the same file whose code has since changed.
    // It does not apply — the judgement was about that code — but a reader should know someone
    // looked before ("previously marked false positive by alice").
    FindingTriage? Previously = null,
    // TFND-314: for a row a suppression dismissed (no verdict of its own), what did — "suppression
    // set "X" (typescript:S2245 in **/celebration.ts)" — so a dismissal is never anonymous.
    string? SuppressedBy = null);

/// <summary>
/// The category's findings split the way the triage surface shows them: what still
/// counts, what a person dismissed (the "Dismissed (N)" filter — never invisible),
/// and blocks whose finding is no longer in this build but still hold the gate.
/// </summary>
public sealed record TriageView(
    IReadOnlyList<TriageRow> Active,
    IReadOnlyList<TriageRow> Dismissed,
    IReadOnlyList<FindingTriage> BlockedElsewhere,
    // TFND-277: verdicts in this category that match no finding of this build. A verdict is about
    // specific code, so editing the flagged line (a new hash) leaves the old verdict behind rather
    // than carrying it to code nobody judged. Listed so it is visibly stale, never silently gone.
    IReadOnlyList<FindingTriage> NotInBuild);

/// <summary>
/// Triage of findings across builds (TFND-278, built to be reused by TFND-277).
///
/// A verdict is stored once per (project, scanner, rule, hash) and projected onto the
/// per-build Finding rows: a dismissal sets them Suppressed — which every count, the
/// score and every gate already exclude — and ingest applies it to each new build.
/// </summary>
public sealed class FindingTriageService(
    FindingsDbContext db,
    CategoryFindingsQuery categories,
    CapabilityEvaluator capabilities,
    AuditLog audit,
    ScoreSnapshotService snapshots,
    ProjectStatusService status)
{
    public async Task<TriageView> LoadAsync(
        Guid projectId, string? commitSha, string category, CancellationToken ct = default)
    {
        if (!await db.Projects.AsNoTracking().AnyAsync(p => p.Id == projectId, ct))
            return new TriageView([], [], [], []);
        // TFND-307: links go to the project's repository on its registered host.
        var source = await SourceHosts.ProjectSource.LoadAsync(db, projectId, ct);

        var cvIds = await categories.ResolveCvIdsAsync(projectId, commitSha, ct);
        var dupeIds = cvIds.Length == 0 ? [] : (await FindingDedupe.DuplicateIdsAsync(db, cvIds, ct)).ToArray();

        var q = CategoryFindingsQuery.Filter(category,
            db.Findings.AsNoTracking().Where(f => cvIds.Contains(f.ComponentVersionId) && !dupeIds.Contains(f.Id)));
        // Fixed rows were auto-closed on this build: not present, nothing to judge.
        var findings = q is null
            ? []
            : await q.Where(f => f.Status != FindingStatus.Fixed)
                .OrderByDescending(f => f.Severity).ThenBy(f => f.FilePath).ThenBy(f => f.Line)
                .ToListAsync(ct);

        var hashes = findings.Select(f => f.Hash).Distinct().ToArray();
        var buildCommit = await db.ComponentVersions.AsNoTracking()
            .Where(cv => cvIds.Contains(cv.Id))
            .ToDictionaryAsync(cv => cv.Id, cv => cv.CommitSha, ct);

        // History across the whole project, not just this build: "first seen" and "seen in
        // N builds" are what tell a reader whether this is new or has been sitting there.
        //
        // Aggregated in the database (TFND-277): a SAST category runs to hundreds of findings
        // seen in a hundred builds — ~60k sightings for tamp-findings' Roslyn set — and this
        // reloads after every verdict.
        var sightings = await (
            from f in db.Findings.AsNoTracking()
            join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where cv.ProjectId == projectId && hashes.Contains(f.Hash)
            group new { cv.CommitSha, cv.CreatedAt } by f.Hash into g
            select new
            {
                Hash = g.Key,
                First = g.Min(x => x.CreatedAt),
                Seen = g.Select(x => x.CommitSha).Distinct().Count(),
            })
            .ToListAsync(ct);
        var firstAtByHash = sightings.ToDictionary(x => x.Hash, x => x.First);
        // The commit of each first sighting: one row per (hash, earliest build), read back by date.
        var earliest = sightings.Select(x => x.First).Distinct().ToArray();
        var firstCommits = await (
            from f in db.Findings.AsNoTracking()
            join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where cv.ProjectId == projectId && hashes.Contains(f.Hash) && earliest.Contains(cv.CreatedAt)
            select new { f.Hash, cv.CommitSha, cv.CreatedAt })
            .ToListAsync(ct);
        var firstCommitByHash = firstCommits
            .Where(x => firstAtByHash.TryGetValue(x.Hash, out var at) && at == x.CreatedAt)
            .GroupBy(x => x.Hash)
            .ToDictionary(g => g.Key, g => g.First().CommitSha);
        var history = sightings.ToDictionary(x => x.Hash, x =>
            (x.First, firstCommitByHash.GetValueOrDefault(x.Hash), Seen: Math.Max(1, x.Seen)));

        var verdicts = await db.FindingTriages.AsNoTracking()
            .Where(t => t.ProjectId == projectId)
            .ToListAsync(ct);
        var byKey = verdicts.ToDictionary(t => new TriageKey(t.Scanner, t.RuleId, t.Hash));

        var now = DateTimeOffset.UtcNow;
        var rows = findings
            // The same identity can sit on two component versions of one commit (flavors).
            .GroupBy(f => new TriageKey(f.Scanner, f.RuleId, f.Hash))
            .Select(g =>
            {
                var f = g.First();
                byKey.TryGetValue(g.Key, out var t);
                var (firstAt, firstCommit, seen) = history.TryGetValue(f.Hash, out var h) ? h : (f.FirstSeen, null, 1);
                var prov = SecretProvenance.Parse(f.Source);
                return new TriageRow(
                    f.Id, g.Key, f.Severity, f.Title, f.Description, f.FilePath, f.Line, f.Snippet, f.Status,
                    prov.Commit, prov.Mode,
                    SecretProvenance.Permalink(source,
                        prov.Commit ?? buildCommit.GetValueOrDefault(f.ComponentVersionId), f.FilePath, f.Line),
                    firstAt, firstCommit, seen,
                    t?.State ?? TriageState.Open, t?.Reason, t?.SetByLogin, t?.SetAt, t?.DueAt,
                    // The row's own status is the authority for "does it count" — it is what
                    // the score read. A Suppression can dismiss it too, with no verdict here.
                    Dismissed: f.Status is FindingStatus.Suppressed or FindingStatus.Accepted
                               || (t is not null && TriageRules.Dismisses(t.State, t.DueAt, now)));
            })
            .ToList();

        var inBuild = rows.Select(r => r.Key).ToHashSet();

        // Verdicts this build carries no finding for — the flagged code was edited (a new hash) or
        // fixed. Blocks are listed separately: they still hold the gate.
        var notInBuild = verdicts
            .Where(t => t.Category == category && t.State != TriageState.Open && !TriageRules.Blocks(t.State))
            .Where(t => !inBuild.Contains(new TriageKey(t.Scanner, t.RuleId, t.Hash)))
            .OrderByDescending(t => t.SetAt)
            .ToList();
        // An open row with no verdict of its own, whose rule a person already judged in the same
        // file: the code changed under the mark. Newest verdict wins.
        var lapsed = notInBuild.Where(t => t.FilePath is not null).ToList();
        rows = rows
            .Select(r => r.State == TriageState.Open && r.SetBy is null && r.FilePath is { } fp
                         && lapsed.FirstOrDefault(t => t.Scanner == r.Key.Scanner && t.RuleId == r.Key.RuleId
                                                       && RepoPath.Matches(t.FilePath, fp)) is { } prior
                ? r with { Previously = prior }
                : r)
            .ToList();
        // TFND-314: name what dismissed each row a suppression holds — which set, and which entry of it.
        bool HeldBySuppression(TriageRow r) => r.Status == FindingStatus.Suppressed && !TriageRules.Dismisses(r.State, r.DueAt, now);
        if (rows.Any(HeldBySuppression))
        {
            var clientId = await db.Projects.AsNoTracking().Where(p => p.Id == projectId).Select(p => p.ClientId).SingleAsync(ct);
            var pool = await Suppressions.SuppressionPools.LoadAsync(db, now, clientId: clientId, ct: ct);
            var target = new SuppressionTarget(clientId, projectId);
            var facts = findings.ToDictionary(f => f.Id, FindingFacts.Of);
            rows = rows
                .Select(r => HeldBySuppression(r)
                             && SuppressionMatcher.Explain(pool, target, facts[r.FindingId], now) is { } by
                    ? r with { SuppressedBy = by.Describe() }
                    : r)
                .ToList();
        }

        var blockedElsewhere = verdicts
            .Where(t => t.Category == category && TriageRules.Blocks(t.State))
            .Where(t => !inBuild.Contains(new TriageKey(t.Scanner, t.RuleId, t.Hash)))
            .OrderBy(t => t.SetAt)
            .ToList();

        return new TriageView(
            rows.Where(r => !r.Dismissed).ToList(),
            rows.Where(r => r.Dismissed).ToList(),
            blockedElsewhere,
            notInBuild);
    }

    /// <summary>
    /// The stable identity of a finding of this project, from any build — so a link to a finding
    /// (<c>?finding=&lt;id&gt;</c>) still opens it on a later build, where the same code is a new row.
    /// </summary>
    public async Task<TriageKey?> KeyOfAsync(Guid projectId, Guid findingId, CancellationToken ct = default)
    {
        var row = await (
            from f in db.Findings.AsNoTracking()
            join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where f.Id == findingId && cv.ProjectId == projectId
            select new { f.Scanner, f.RuleId, f.Hash })
            .FirstOrDefaultAsync(ct);
        return row is null ? null : new TriageKey(row.Scanner, row.RuleId, row.Hash);
    }

    /// <summary>
    /// Record a verdict on a finding and apply it to every build that carries it.
    ///
    /// The actor must have been resolved at this project's scope. Agents are refused
    /// outright: an agent may PROPOSE, never dismiss or decide (ADR 0019) — and a
    /// verdict here moves the score and the gates.
    /// </summary>
    public async Task<Result<TriageState>> ApplyAsync(
        Principal actor, Guid projectId, string category, TriageKey key, TriageAction action,
        string? reason, DateTimeOffset? dueAt = null, CancellationToken ct = default)
    {
        // Agent principals carry no user (McpTokenService). Refused here, in the layer
        // beneath every transport, so no future tool can route around it.
        if (actor.UserId == Guid.Empty)
            return Result<TriageState>.Denied(
                "Agents may propose, never decide (ADR 0019): a person has to make a triage call.");

        if (!TriageRules.ActionsFor(category).Contains(action))
            return Result<TriageState>.Invalid($"{action} is not offered for the {category} category.");

        var needed = TriageRules.IsHardening(action) ? Capability.HardenGates : Capability.AuthorSuppression;
        var decision = capabilities.Evaluate(actor, needed);
        if (!decision.Allowed) return Result<TriageState>.Denied(decision.Reason!);

        var why = reason?.Trim() ?? "";
        if (why.Length == 0)
            return Result<TriageState>.Invalid(action == TriageAction.Resolve
                ? "Say how it was resolved — e.g. which credential was rotated or revoked, and when."
                : "A reason is required — it is what the next reader, and an assessor, sees.");
        if (why.Length > 2048) return Result<TriageState>.Invalid("Keep the reason under 2048 characters.");

        var now = DateTimeOffset.UtcNow;
        if (dueAt is not null)
        {
            if (action is not (TriageAction.Acknowledge or TriageAction.WontFix))
                return Result<TriageState>.Invalid($"{action} takes no date.");
            if (dueAt <= now) return Result<TriageState>.Invalid("That date is in the past.");
        }

        var project = await db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId).Select(p => new { p.Id, p.ClientId })
            .FirstOrDefaultAsync(ct);
        if (project is null) return Result<TriageState>.Invalid("No such project.");

        var verdict = await db.FindingTriages.FirstOrDefaultAsync(t =>
            t.ProjectId == projectId && t.Scanner == key.Scanner && t.RuleId == key.RuleId && t.Hash == key.Hash, ct);

        // The newest sighting, for what the verdict records about the finding. A block
        // can outlive its finding, so a missing finding is fine when a verdict exists.
        var latest = await (
            from f in db.Findings.AsNoTracking()
            join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where cv.ProjectId == projectId && f.Scanner == key.Scanner && f.RuleId == key.RuleId && f.Hash == key.Hash
            orderby f.LastSeen descending
            select new { f.Title, f.FilePath })
            .FirstOrDefaultAsync(ct);
        if (latest is null && verdict is null)
            return Result<TriageState>.Invalid("That finding does not exist in this project.");

        var from = verdict?.State ?? TriageState.Open;
        if (TriageRules.Refusal(from, action) is { } refusal) return Result<TriageState>.Invalid(refusal);

        var to = TriageRules.Target(action);
        if (verdict is null)
        {
            verdict = new FindingTriage
            {
                ProjectId = projectId, Scanner = key.Scanner, RuleId = key.RuleId, Hash = key.Hash,
                Category = category, Reason = why, SetByLogin = actor.Login, Title = latest!.Title,
            };
            db.FindingTriages.Add(verdict);
        }
        verdict.State = to;
        verdict.Reason = why;
        verdict.DueAt = dueAt;
        verdict.SetByUserId = actor.UserId;
        verdict.SetByLogin = actor.Login;
        verdict.SetAt = now;
        if (latest is not null)
        {
            verdict.Title = latest.Title;
            verdict.FilePath = latest.FilePath;
        }

        var scope = ScopeTarget.Project(project.ClientId, projectId);
        audit.Record(actor, AuditActionFor(action), AuditClass.Risk, scope,
            subjectId: verdict.Id, subjectKind: nameof(FindingTriage),
            detail: $"{key.Scanner} {key.RuleId}{(verdict.FilePath is { } p ? " in " + p : "")} [{category}]: "
                    + $"{TriageRules.Label(from)} → {TriageRules.Label(to)}"
                    + (dueAt is { } d ? $" (until {d:yyyy-MM-dd})" : "")
                    + (action == TriageAction.Resolve ? " — rotation attested: " : ": ") + why);

        var touchedCommits = await ProjectOntoFindingsAsync(project.ClientId, projectId, key,
            TriageRules.Dismisses(to, dueAt, now), now, ct);

        await db.SaveChangesAsync(ct);

        // Re-freeze the newest affected build's score (TFND-176) so the portfolio and the
        // trend move with the verdict. Older builds keep the score they were frozen with:
        // that point in the trend is what was believed then.
        // Recording the snapshot also re-derives the project's stored status (TFND-304); a verdict
        // that touched only builds with no commit sha gets no snapshot, so it refreshes directly.
        if (touchedCommits.Count > 0)
            await snapshots.RecordForCommitAsync(projectId, touchedCommits[0], ct);
        else
            await status.ProjectChangedAsync(projectId, ct);

        return Result<TriageState>.Ok(to);
    }

    /// <summary>
    /// Set every build's row for this identity to match the verdict. Returns the commits
    /// whose rows changed, newest first.
    /// </summary>
    private async Task<List<string>> ProjectOntoFindingsAsync(
        Guid clientId, Guid projectId, TriageKey key, bool dismiss, DateTimeOffset now, CancellationToken ct)
    {
        var rows = await (
            from f in db.Findings
            join cv in db.ComponentVersions on f.ComponentVersionId equals cv.Id
            where cv.ProjectId == projectId && f.Scanner == key.Scanner && f.RuleId == key.RuleId && f.Hash == key.Hash
                  && (f.Status == FindingStatus.Open || f.Status == FindingStatus.Suppressed)
            select new { Finding = f, cv.CommitSha, cv.CreatedAt })
            .ToListAsync(ct);

        // Un-dismissing must not reopen a row a Suppression still covers: that is a
        // separate decision with its own expiry and its own author.
        //
        // TFND-314: a suppression set is part of that same pool, so un-dismissing a row a set covers
        // leaves it Suppressed too.
        var pool = dismiss
            ? SuppressionPool.Empty
            : await Suppressions.SuppressionPools.LoadAsync(db, now, clientId: clientId, ct: ct);
        var target = new SuppressionTarget(clientId, projectId);

        var touched = new List<(string Sha, DateTimeOffset At)>();
        foreach (var r in rows)
        {
            var f = r.Finding;
            var next = dismiss
                ? FindingStatus.Suppressed
                : SuppressionMatcher.AnyCovers(pool, target, FindingFacts.Of(f), now)
                    ? FindingStatus.Suppressed
                    : FindingStatus.Open;
            if (f.Status == next) continue;
            f.Status = next;
            if (r.CommitSha is { } sha) touched.Add((sha, r.CreatedAt));
        }

        return touched.OrderByDescending(t => t.At).Select(t => t.Sha).Distinct().ToList();
    }

    private static string AuditActionFor(TriageAction action) => action switch
    {
        TriageAction.FalsePositive => AuditActions.FindingFalsePositive,
        TriageAction.Acknowledge => AuditActions.FindingAcknowledged,
        TriageAction.WontFix => AuditActions.FindingWontFix,
        TriageAction.Block => AuditActions.FindingBlocked,
        TriageAction.Resolve => AuditActions.FindingResolved,
        TriageAction.Reopen => AuditActions.FindingReopened,
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, null),
    };
}

/// <summary>
/// Verdicts as the rest of the system consumes them: ingest (does a new build's row
/// start dismissed?), the expiry sweep (is it still covered?) and gate evaluation
/// (what is blocked?).
/// </summary>
public static class TriageCoverage
{
    /// <summary>Identities a verdict currently dismisses, across the given projects.</summary>
    public static async Task<HashSet<(Guid ProjectId, ScannerKind Scanner, string RuleId, string Hash)>> DismissedAsync(
        FindingsDbContext db, IReadOnlyCollection<Guid> projectIds, DateTimeOffset now, CancellationToken ct)
    {
        var rows = await db.FindingTriages.AsNoTracking()
            .Where(t => projectIds.Contains(t.ProjectId)
                && (t.State == TriageState.FalsePositive || t.State == TriageState.WontFix || t.State == TriageState.Resolved))
            .Select(t => new { t.ProjectId, t.Scanner, t.RuleId, t.Hash, t.State, t.DueAt })
            .ToListAsync(ct);
        return rows
            .Where(t => TriageRules.Dismisses(t.State, t.DueAt, now))
            .Select(t => (t.ProjectId, t.Scanner, t.RuleId, t.Hash))
            .ToHashSet();
    }

    /// <summary>
    /// Withdraw every Won't fix whose expiry has passed (TFND-277): the verdict goes back to Open,
    /// with a system audit entry naming whose acceptance ran out. The verdict rows are written
    /// here; the audit entries are not saved here — the hourly sweep saves them together with the
    /// rows it reopens, inside its transaction, so the log and the state cannot part.
    ///
    /// TFND-319: each withdrawal is a CONDITIONAL update (still Won't fix, still past due), and only
    /// a row this call actually changed is audited and returned. Two sweeps that overlap — the
    /// hourly one and a manual run, say — both read the same expired verdict; with a tracked write
    /// both would flip it and both would log "won't fix → open". With the guard the second finds
    /// nothing left to change (Postgres re-checks the WHERE once the first commits) and stays quiet.
    /// Rows are taken in id order so two overlapping sweeps lock them in the same order.
    ///
    /// Why flip the verdict rather than leave an expired WontFix for readers to interpret:
    /// every reader would have to remember that a WontFix with a past date means "open", and
    /// re-marking it Won't fix would be refused as "already marked". The person and reason are
    /// kept in the new reason text and in the audit trail.
    /// </summary>
    public static async Task<IReadOnlyList<FindingTriage>> ExpireWontFixAsync(
        FindingsDbContext db, AuditLog audit, DateTimeOffset asOf, CancellationToken ct)
    {
        var expired = await db.FindingTriages.AsNoTracking()
            .Where(t => t.State == TriageState.WontFix && t.DueAt != null && t.DueAt <= asOf)
            .OrderBy(t => t.Id)
            .ToListAsync(ct);
        if (expired.Count == 0) return expired;

        var clients = await db.Projects.AsNoTracking()
            .Where(p => expired.Select(t => t.ProjectId).Contains(p.Id))
            .ToDictionaryAsync(p => p.Id, p => p.ClientId, ct);

        var withdrawn = new List<FindingTriage>(expired.Count);
        foreach (var t in expired)
        {
            var by = t.SetByLogin;
            var was = $"won't fix by {by} until {t.DueAt:yyyy-MM-dd}: {t.Reason}";
            var reason = was.Length <= 2048 ? "Expired — " + was : "Expired — " + was[..2030] + "…";

            var changed = await db.FindingTriages
                .Where(x => x.Id == t.Id && x.State == TriageState.WontFix && x.DueAt != null && x.DueAt <= asOf)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(x => x.State, TriageState.Open)
                    .SetProperty(x => x.Reason, reason)
                    .SetProperty(x => x.DueAt, (DateTimeOffset?)null)
                    .SetProperty(x => x.SetAt, asOf)
                    .SetProperty(x => x.SetByUserId, Guid.Empty)
                    .SetProperty(x => x.SetByLogin, "system"), ct);
            // Another sweep withdrew it first, or a person re-decided it meanwhile: not ours to log.
            if (changed == 0) continue;

            // The detached copy, brought in line with the row, is what the caller reads the reason from.
            t.State = TriageState.Open;
            t.Reason = reason;
            t.DueAt = null;
            t.SetAt = asOf;
            t.SetByUserId = Guid.Empty;
            t.SetByLogin = "system";
            withdrawn.Add(t);

            audit.RecordSystem(AuditActions.FindingWontFixExpired, AuditClass.Risk,
                ScopeTarget.Project(clients.GetValueOrDefault(t.ProjectId), t.ProjectId),
                subjectId: t.Id, subjectKind: nameof(FindingTriage),
                detail: $"{t.Scanner} {t.RuleId}{(t.FilePath is { } p ? " in " + p : "")} [{t.Category}]: "
                        + $"won't fix → open — the acceptance by {by} expired. Was: {was}");
        }
        return withdrawn;
    }

    /// <summary>Secret blocks on a project, oldest first — the verifiedSecrets gate's input.</summary>
    public static async Task<IReadOnlyList<FindingBlock>> SecretBlocksAsync(
        FindingsDbContext db, Guid projectId, CancellationToken ct)
    {
        var rows = await db.FindingTriages.AsNoTracking()
            .Where(t => t.ProjectId == projectId && t.State == TriageState.Blocked && t.Category == "secrets")
            .OrderBy(t => t.SetAt)
            .Select(t => new { t.RuleId, t.FilePath, t.SetByLogin, t.Reason, t.SetAt })
            .ToListAsync(ct);
        return rows.Select(t => new FindingBlock(t.RuleId, t.FilePath, t.SetByLogin, t.Reason, t.SetAt)).ToList();
    }
}
