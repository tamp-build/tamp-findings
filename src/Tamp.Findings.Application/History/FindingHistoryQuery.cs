using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.History;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Suppressions;
using Tamp.Findings.Domain.Triage;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.History;

/// <summary>A canonical commit, as a history row names it.</summary>
public sealed record HistoryCommit(string Sha, DateTimeOffset At);

/// <summary>Who took a still-reported finding out of the count, and why.</summary>
/// <param name="How">"false positive", "won't fix", "resolved", "suppressed", "accepted risk".</param>
public sealed record HistoryDismissal(string How, string? By, string? Reason, DateTimeOffset? At);

/// <summary>An earlier stretch of a reopened finding: present from → last seen, fixed by (or re-identified on).</summary>
public sealed record HistoryInterval(HistoryCommit From, HistoryCommit LastSeen, HistoryCommit? FixedBy, bool ByRescan, bool Reidentified = false);

/// <summary>
/// One finding that is no longer among the current findings, or came back after a fix.
/// </summary>
/// <param name="Key">Stable identity, for rendering.</param>
/// <param name="Title">Advisory id, finding title or test name.</param>
/// <param name="Detail">Scanner · rule, package@version, or test assembly.</param>
/// <param name="Note">The last error of a failing test; the fixed-in version of a CVE.</param>
/// <param name="Introduced">The first canonical commit it was seen on — before the window when <paramref name="IntroducedBeforeWindow"/>.</param>
/// <param name="LastSeen">The last commit that reported it.</param>
/// <param name="ResolvedBy">The commit whose successful scan no longer reported it (the rescanned commit itself for a rescan).</param>
/// <param name="ResolvedAt">When: the commit's first ingest, or the rescan's completion.</param>
/// <param name="Verdict">A triage verdict on the identity, whatever happened to it ("blocked by alice").</param>
/// <param name="Earlier">A reopened finding's previous stretches, oldest first.</param>
/// <param name="MovedTo">Re-identified: where the same rule in the same file reappeared ("path:line").</param>
/// <param name="Lineage">How many re-identifications <paramref name="Introduced"/> was carried back through.</param>
public sealed record FindingHistoryRow(
    string Key, HistoryKind Kind, Severity? Severity,
    string Title, string? Detail, string? Location, string? Note, string? ReferenceUrl,
    HistoryCommit Introduced, bool IntroducedBeforeWindow, HistoryCommit LastSeen,
    HistoryCommit? ResolvedBy, DateTimeOffset? ResolvedAt, bool ResolvedByRescan,
    HistoryDismissal? Dismissal, string? Verdict, IReadOnlyList<HistoryInterval> Earlier,
    string? MovedTo = null, int Lineage = 0)
{
    /// <summary>
    /// How long it was open: to the fix, to the dismissal, or — not rescanned — at least until
    /// it was last seen. Null for a reopened finding, which is still open.
    /// </summary>
    public TimeSpan? OpenFor => Kind switch
    {
        HistoryKind.Fixed when ResolvedAt is { } r => r - Introduced.At,
        HistoryKind.Dismissed when Dismissal?.At is { } d && d > Introduced.At => d - Introduced.At,
        HistoryKind.NotRescanned => LastSeen.At - Introduced.At,
        _ => null,
    };

    /// <summary>When the row's state was reached — what the list is ordered by, newest first.</summary>
    public DateTimeOffset EventAt => Kind switch
    {
        HistoryKind.Fixed or HistoryKind.Reidentified => ResolvedAt ?? LastSeen.At,
        HistoryKind.Dismissed => Dismissal?.At ?? LastSeen.At,
        HistoryKind.Reopened => Earlier.Count > 0 && Earlier[^1].FixedBy is { } f ? f.At : LastSeen.At,
        _ => LastSeen.At,
    };
}

/// <summary>A category's finding history over a window of canonical commits.</summary>
/// <param name="AsOf">The newest commit in the window — what "still present" is relative to.</param>
/// <param name="OlderCount">Findings last seen before the window: there, but not listed.</param>
/// <param name="Repository">GitHub "owner/name", for commit and compare links.</param>
public sealed record FindingHistoryView(
    bool Supported, IReadOnlyList<FindingHistoryRow> Rows, DateTimeOffset Since, bool Truncated,
    HistoryCommit? AsOf, int OlderCount, SourceRepository? Source)
{
    public static readonly FindingHistoryView Unsupported = new(false, [], default, false, null, 0, null);
}

/// <summary>
/// "What was found, and which build fixed it" for a category page (TFND-284): findings that are
/// no longer current — fixed, dismissed, or of unknown fate because nothing rescanned them — and
/// findings that came back after a fix.
///
/// Computed on read from what every build already stores. A finding identity is followed across
/// the canonical commits of the window (one per commit, every flavor of it together — TFND-271),
/// and each commit says Present, Absent, NotScanned or DroppedOnRescan about it; the rules that
/// turn that into "fixed by X" are <see cref="FindingLifecycle"/>'s. The one that matters most:
/// absence counts as a fix only on a commit where the identity's scanner has a SUCCEEDED run or
/// receipt.
///
/// Scan status is judged per COMMIT, not per flavor: in the lab the DAST receipts sit on a
/// commit's unflavored build while its findings sit on the "deployed" flavor, so a per-flavor
/// test would call every DAST finding unscanned forever. Like-for-like comes from the scanner
/// instead — each scanner reports from the one flavor it runs on.
///
/// A SAST/DAST/secret identity is a hash, and a hash changes when the code under it is touched or
/// the emitter respells the path: those "fix + new finding" pairs on one commit are re-identified,
/// not fixed (<see cref="Reidentification"/>), and the new identity keeps the old one's start.
///
/// Findings categories are aggregated in SQL (one row per identity, not per build): tamp-findings
/// holds ~65k finding rows across ~110 commits. Per-commit detail is read only for identities whose
/// aggregate shows a gap (a regression or a rescan drop). CVEs and failing tests are small enough to
/// read per commit directly.
/// </summary>
public sealed class FindingHistoryQuery(FindingsDbContext db)
{
    /// <summary>Categories with a per-item lifecycle. Not licences or coverage: nothing there is "fixed".</summary>
    public static bool Supports(string category) => category is
        "cve" or "sastSevere" or "sastLow" or "dastSevere" or "dastLow" or "secrets" or "tests";

    private static readonly ScannerKind[] Sca = [ScannerKind.OsvScanner, ScannerKind.Grype];

    public async Task<FindingHistoryView> LoadAsync(
        Guid projectId, string category, DateTimeOffset? since = null, CancellationToken ct = default)
    {
        if (!Supports(category)) return FindingHistoryView.Unsupported;

        var project = await db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId)
            .Select(p => new { p.ClientId })
            .FirstOrDefaultAsync(ct);
        if (project is null) return FindingHistoryView.Unsupported;
        // TFND-307: compare links go to the project's repository on its registered host.
        var source = await SourceHosts.ProjectSource.LoadAsync(db, projectId, ct);

        var window = await CommitHistory.CanonicalCommitsAsync(db, projectId, since, ct);
        if (window.Commits.Count == 0)
            return new FindingHistoryView(true, [], window.Since, false, null, 0, source);

        var w = new Window(window.Commits.Reverse().ToArray());
        var (tracked, older) = category switch
        {
            "cve" => await CvesAsync(projectId, w, ct),
            "tests" => await TestsAsync(projectId, w, ct),
            _ => await FindingsAsync(projectId, project.ClientId, category, w, ct),
        };

        var rows = tracked
            .Select(t => ToRow(t, w))
            .OfType<FindingHistoryRow>()
            .OrderByDescending(r => r.EventAt)
            .ThenBy(r => r.Title, StringComparer.Ordinal)
            .ToList();
        return new FindingHistoryView(true, rows, window.Since, window.Truncated,
            new HistoryCommit(w.Commits[^1].CommitSha, w.Commits[^1].BuiltAt), older, source);
    }

    // ---- the window ------------------------------------------------------------------------

    /// <summary>The window's commits oldest → newest, and the lookups every source needs.</summary>
    private sealed class Window
    {
        public Window(CommitHistory.CommitBuilds[] commits)
        {
            Commits = commits;
            for (var i = 0; i < commits.Length; i++)
            {
                foreach (var id in commits[i].ComponentVersionIds) IndexOfBuild[id] = i;
                // A commit's date is its first ingest; two commits first ingested in the same
                // microsecond would collide here, and the later one wins — harmless for ordering.
                IndexOfTime[commits[i].BuiltAt.UtcDateTime] = i;
            }
            Ids = commits.SelectMany(c => c.ComponentVersionIds).ToArray();
        }

        public CommitHistory.CommitBuilds[] Commits { get; }
        public Guid[] Ids { get; }
        public Dictionary<Guid, int> IndexOfBuild { get; } = [];
        public Dictionary<DateTime, int> IndexOfTime { get; } = [];
        public int Count => Commits.Length;
        public DateTimeOffset Oldest => Commits[0].BuiltAt;
        public HistoryCommit At(int i) => new(Commits[i].CommitSha, Commits[i].BuiltAt);
    }

    /// <summary>One identity's timeline plus what its row shows.</summary>
    private sealed class Tracked
    {
        public required string Key { get; init; }
        public required Sighting[] Timeline { get; init; }
        /// <summary>Read once the timeline is complete; cached because every stage asks.</summary>
        public IReadOnlyList<PresenceInterval> Intervals => _intervals ??= FindingLifecycle.Intervals(Timeline);
        private IReadOnlyList<PresenceInterval>? _intervals;
        public Severity? Severity { get; set; }
        public string Title { get; set; } = "";
        public string? Detail { get; set; }
        public string? Location { get; set; }
        public string? Note { get; set; }
        public string? ReferenceUrl { get; set; }
        public HistoryCommit? IntroducedBefore { get; set; }
        public HistoryDismissal? Dismissal { get; set; }
        public string? Verdict { get; set; }
        /// <summary>When the rescan that dropped it completed, per commit index.</summary>
        public Dictionary<int, DateTimeOffset> DropAt { get; } = [];
        /// <summary>Intervals that ended in a re-identification, not a fix: where it went.</summary>
        public Dictionary<int, string?> MovedTo { get; } = [];
        /// <summary>Intervals that began as a re-identification of an older identity's interval.</summary>
        public Dictionary<int, (Tracked From, int Interval)> InheritsFrom { get; } = [];
    }

    /// <summary>
    /// Where an interval's finding really started: through any chain of re-identifications back to
    /// the identity it was first seen under (the window's edge being an earlier "introduced before").
    /// </summary>
    private static (HistoryCommit At, bool BeforeWindow, int Hops) IntroducedOf(Tracked t, int interval, Window w)
    {
        var hops = 0;
        while (t.InheritsFrom.TryGetValue(interval, out var from) && hops < 64)
        {
            (t, interval) = from;
            hops++;
        }
        return interval == 0 && t.IntroducedBefore is { } before
            ? (before, true, hops)
            : (w.At(t.Intervals[interval].First), false, hops);
    }

    private static FindingHistoryRow? ToRow(Tracked t, Window w)
    {
        var intervals = t.Intervals;
        if (FindingLifecycle.Classify(intervals, t.Dismissal is not null) is not { } kind) return null;
        if (kind == HistoryKind.Fixed && t.MovedTo.ContainsKey(intervals.Count - 1)) kind = HistoryKind.Reidentified;

        var last = intervals[^1];
        HistoryCommit? resolvedBy = null;
        DateTimeOffset? resolvedAt = null;
        if (last.ResolvedAt is { } r)
        {
            resolvedBy = w.At(r);
            resolvedAt = last.End == IntervalEnd.FixedByRescan && t.DropAt.TryGetValue(r, out var d) ? d : resolvedBy.At;
        }

        var earlier = intervals.Take(intervals.Count - 1)
            .Select((i, n) => new HistoryInterval(w.At(i.First), w.At(i.LastPresent),
                i.ResolvedAt is { } x ? w.At(x) : null, i.End == IntervalEnd.FixedByRescan, t.MovedTo.ContainsKey(n)))
            .ToList();

        var (introduced, beforeWindow, hops) = IntroducedOf(t, 0, w);
        return new FindingHistoryRow(
            t.Key, kind, t.Severity, t.Title, t.Detail, t.Location, t.Note, t.ReferenceUrl,
            introduced, beforeWindow,
            w.At(last.LastPresent), resolvedBy, resolvedAt, last.End == IntervalEnd.FixedByRescan,
            kind == HistoryKind.Dismissed ? t.Dismissal : null, t.Verdict, earlier,
            kind == HistoryKind.Reidentified ? t.MovedTo[intervals.Count - 1] : null, hops);
    }

    /// <summary>The commits where any of <paramref name="scanners"/> has a SUCCEEDED run or receipt.</summary>
    private async Task<List<(int Index, ScannerKind Scanner, DateTimeOffset CompletedAt)>> SucceededAsync(
        Window w, ScannerKind[]? scanners, CancellationToken ct)
    {
        var ids = w.Ids;
        var runs = await db.ScanRuns.AsNoTracking()
            .Where(r => ids.Contains(r.ComponentVersionId) && r.Status == ScanRunStatus.Succeeded
                && (scanners == null || scanners.Contains(r.Scanner)))
            .Select(r => new { r.ComponentVersionId, r.Scanner, r.CompletedAt })
            .ToListAsync(ct);
        // A receipt no run backs (before TFND-272, or seeded) is still a scan that happened.
        var receipts = await db.ScanRunReceipts.AsNoTracking()
            .Where(r => ids.Contains(r.ComponentVersionId) && r.Status == ScanRunStatus.Succeeded
                && (scanners == null || scanners.Contains(r.Scanner)))
            .Select(r => new { r.ComponentVersionId, r.Scanner, r.CompletedAt })
            .ToListAsync(ct);
        return runs.Concat(receipts)
            .Select(r => (w.IndexOfBuild[r.ComponentVersionId], r.Scanner, r.CompletedAt))
            .ToList();
    }

    // ---- findings: SAST, DAST, secrets -------------------------------------------------------

    private async Task<(List<Tracked>, int)> FindingsAsync(
        Guid projectId, Guid clientId, string category, Window w, CancellationToken ct)
    {
        var ids = w.Ids;
        var succeeded = await SucceededAsync(w, null, ct);
        var scanned = succeeded.Select(s => (s.Index, s.Scanner)).ToHashSet();
        // A commit the scanner posted findings for is a scan too — ingest's own rule for
        // auto-closing (TFND-155: a non-empty batch is proof it ran). Before receipts were sent
        // for every scanner, that was the only evidence; without it a fix lands on the next commit
        // that HAS a receipt, and the new identity a re-identification would pair it with started
        // commits earlier (the lab's a7ad0af: 191 "fixes" that were line moves). A build whose run
        // of that scanner did not succeed stays unscanned — partial output proves nothing.
        var notOk = (await db.ScanRuns.AsNoTracking()
                .Where(r => ids.Contains(r.ComponentVersionId) && r.Status != ScanRunStatus.Succeeded)
                .Select(r => new { r.ComponentVersionId, r.Scanner })
                .Concat(db.ScanRunReceipts.AsNoTracking()
                    .Where(r => ids.Contains(r.ComponentVersionId) && r.Status != ScanRunStatus.Succeeded)
                    .Select(r => new { r.ComponentVersionId, r.Scanner }))
                .ToListAsync(ct))
            .Select(r => (r.ComponentVersionId, r.Scanner))
            .ToHashSet();
        var posted = await db.Findings.AsNoTracking()
            .Where(f => ids.Contains(f.ComponentVersionId))
            .Select(f => new { f.ComponentVersionId, f.Scanner })
            .Distinct()
            .ToListAsync(ct);
        foreach (var p in posted)
            if (!notOk.Contains((p.ComponentVersionId, p.Scanner))) scanned.Add((w.IndexOfBuild[p.ComponentVersionId], p.Scanner));
        // The same set as SQL-comparable keys, so the aggregate can count scanned sightings.
        var scannedKeys = scanned.Select(s => w.Commits[s.Index].CommitSha + ":" + (int)s.Scanner).Distinct().ToArray();

        IQueryable<Finding> Family() =>
            CategoryFindingsQuery.Family(category, db.Findings.AsNoTracking().Where(f => ids.Contains(f.ComponentVersionId)))!;

        var heads = db.ComponentVersions.AsNoTracking()
            .Where(cv => ids.Contains(cv.Id))
            .GroupBy(cv => cv.CommitSha!)
            .Select(g => new { Sha = g.Key, At = g.Min(cv => cv.CreatedAt) });

        var sightings =
            from f in Family()
            join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            join h in heads on cv.CommitSha equals h.Sha
            select new
            {
                f.Scanner, f.RuleId, f.Hash, h.At,
                Present = f.Status != FindingStatus.Fixed,
                Scanned = scannedKeys.Contains(cv.CommitSha + ":" + ((int)f.Scanner).ToString()),
            };

        // One row per identity: its first and last commit, and enough counts to tell a clean
        // stretch from one with a gap in it.
        var identities = await sightings
            .GroupBy(s => new { s.Scanner, s.RuleId, s.Hash })
            .Select(g => new
            {
                g.Key.Scanner, g.Key.RuleId, g.Key.Hash,
                First = g.Min(s => s.At),
                LastAny = g.Max(s => s.At),
                FixedRows = g.Count(s => !s.Present),
                SeenScanned = g.Where(s => s.Scanned).Select(s => s.At).Distinct().Count(),
            })
            .ToListAsync(ct);

        int ScannedBetween(ScannerKind s, int from, int to)
        {
            var n = 0;
            for (var i = from; i <= to; i++) if (scanned.Contains((i, s))) n++;
            return n;
        }

        var tracked = new Dictionary<(ScannerKind, string, string), Tracked>();
        var gapped = new List<(ScannerKind Scanner, string RuleId, string Hash)>();
        foreach (var x in identities)
        {
            var first = w.IndexOfTime[x.First.UtcDateTime];
            var last = w.IndexOfTime[x.LastAny.UtcDateTime];
            var timeline = new Sighting[w.Count];
            // Clean stretch: present on every scanned commit from first to last sighting, never
            // dropped by a rescan. Unscanned commits inside it are filled as present, which changes
            // nothing — an unscanned commit never closes a stretch.
            if (x.FixedRows == 0 && x.SeenScanned >= ScannedBetween(x.Scanner, first, last))
            {
                for (var i = first; i <= last; i++) timeline[i] = Sighting.Present;
                for (var i = last + 1; i < w.Count; i++)
                    timeline[i] = scanned.Contains((i, x.Scanner)) ? Sighting.Absent : Sighting.NotScanned;
            }
            else
            {
                gapped.Add((x.Scanner, x.RuleId, x.Hash));
            }
            tracked[(x.Scanner, x.RuleId, x.Hash)] = new Tracked { Key = $"{x.Scanner}|{x.RuleId}|{x.Hash}", Timeline = timeline };
        }

        // Identities with a gap or a rescan drop: read their sightings per commit.
        if (gapped.Count > 0)
        {
            var hashes = gapped.Select(g => g.Hash).Distinct().ToArray();
            var detail = await Family()
                .Where(f => hashes.Contains(f.Hash))
                .Select(f => new { f.ComponentVersionId, f.Scanner, f.RuleId, f.Hash, f.Status, f.LastSeen })
                .ToListAsync(ct);
            var byIdentity = detail.ToLookup(d => (d.Scanner, d.RuleId, d.Hash));
            foreach (var key in gapped)
            {
                var t = tracked[key];
                var atCommit = byIdentity[key].ToLookup(d => w.IndexOfBuild[d.ComponentVersionId]);
                for (var i = 0; i < w.Count; i++)
                {
                    var here = atCommit[i].ToList();
                    if (here.Any(d => d.Status != FindingStatus.Fixed)) t.Timeline[i] = Sighting.Present;
                    else if (here.Count > 0)
                    {
                        // Seen on this commit and closed by a later run of it: the rescan is the fix.
                        t.Timeline[i] = Sighting.DroppedOnRescan;
                        var seen = here.Max(d => d.LastSeen);
                        var rescan = succeeded
                            .Where(s => s.Index == i && s.Scanner == key.Scanner && s.CompletedAt > seen)
                            .Select(s => (DateTimeOffset?)s.CompletedAt).Min();
                        if (rescan is { } at) t.DropAt[i] = at;
                    }
                    else t.Timeline[i] = scanned.Contains((i, key.Scanner)) ? Sighting.Absent : Sighting.NotScanned;
                }
            }
        }

        await PairReidentificationsAsync(w, tracked, ct);

        // Which identities would show — before paying for their display rows.
        var stillPresent = tracked
            .Where(kv => kv.Value.Intervals is { Count: > 0 } iv && iv[^1].End == IntervalEnd.StillPresent)
            .Select(kv => kv.Key)
            .ToHashSet();
        await DismissalsAsync(projectId, clientId, category, w, tracked, stillPresent, ct);

        var shown = tracked
            .Where(kv => FindingLifecycle.Classify(kv.Value.Intervals, kv.Value.Dismissal is not null) is not null)
            .ToDictionary(kv => kv.Key, kv => kv.Value);

        // Display from each identity's LAST sighting, and the severity band read off it: an
        // identity re-rated from High to Medium belongs to sastLow's history, not sastSevere's.
        if (shown.Count > 0)
        {
            var hashes = shown.Keys.Select(k => k.Item3).Distinct().ToArray();
            var lastBuilds = shown.Values
                .Select(t => t.Intervals[^1].LastPresent)
                .Distinct()
                .SelectMany(i => w.Commits[i].ComponentVersionIds)
                .ToArray();
            // Band filter in SQL, with the category's own predicate: a last row outside the band
            // is simply absent here, and the identity drops out of this category's history.
            var display = await CategoryFindingsQuery.Filter(category, db.Findings.AsNoTracking()
                    .Where(f => lastBuilds.Contains(f.ComponentVersionId) && hashes.Contains(f.Hash)))!
                .Select(f => new { f.ComponentVersionId, f.Hash, f.Scanner, f.RuleId, f.Severity, f.Title, f.FilePath, f.Line })
                .ToListAsync(ct);
            var byKey = display
                .GroupBy(f => (f.Scanner, f.RuleId, f.Hash, w.IndexOfBuild[f.ComponentVersionId]))
                .ToDictionary(g => g.Key, g => g.First());

            foreach (var (key, t) in shown)
            {
                var lastIndex = t.Intervals[^1].LastPresent;
                if (!byKey.TryGetValue((key.Item1, key.Item2, key.Item3, lastIndex), out var row))
                {
                    shown.Remove(key);
                    continue;
                }
                t.Severity = row.Severity;
                t.Title = row.Title;
                t.Detail = $"{row.Scanner} · {row.RuleId}";
                t.Location = row.FilePath is { } p ? (row.Line is { } l ? $"{p}:{l}" : p) : null;
            }

            await IntroducedBeforeAsync(projectId, w, shown, ct);
        }

        // Last seen before the window and not in it: history the window does not reach.
        var oldest = w.Oldest;
        var inWindow = Family().Select(f => f.Hash);
        var older = await (
                from f in CategoryFindingsQuery.Filter(category, db.Findings.AsNoTracking())!
                join cv in CommitHistory.Canonical(db, projectId) on f.ComponentVersionId equals cv.Id
                where cv.CreatedAt < oldest && !inWindow.Contains(f.Hash)
                select f.Hash)
            .Distinct()
            .CountAsync(ct);

        return (shown.Values.ToList(), older);
    }

    /// <summary>
    /// Pair "stopped on commit C" with "started on commit C" for the same scanner, rule and file
    /// (<see cref="Reidentification"/>): a hash that changed is a move, not a fix. The new identity
    /// inherits the old one's start, so a finding that moved twice still reads as introduced where
    /// it first appeared. Not for CVEs (keyed on advisory + package) or tests (keyed on the name).
    /// </summary>
    private async Task PairReidentificationsAsync(
        Window w, Dictionary<(ScannerKind, string, string), Tracked> tracked, CancellationToken ct)
    {
        var ends = tracked
            .SelectMany(kv => kv.Value.Intervals.Select((iv, j) => (Key: kv.Key, J: j, Iv: iv)))
            .Where(x => x.Iv.End is IntervalEnd.Fixed or IntervalEnd.FixedByRescan && x.Iv.ResolvedAt is not null)
            .Select(x => (C: x.Iv.ResolvedAt!.Value, x.Key, x.J, Last: x.Iv.LastPresent))
            .ToList();
        if (ends.Count == 0) return;
        var groups = ends.Select(e => (e.C, e.Key.Item1, e.Key.Item2)).ToHashSet();
        var starts = tracked
            .SelectMany(kv => kv.Value.Intervals.Select((iv, j) => (C: iv.First, Key: kv.Key, J: j)))
            .Where(s => groups.Contains((s.C, s.Key.Item1, s.Key.Item2)))
            .ToList();
        if (starts.Count == 0) return;

        // Where each side was: the old one on its last sighting, the new one on commit C.
        var builds = ends.Select(e => e.Last).Concat(starts.Select(s => s.C)).Distinct()
            .SelectMany(i => w.Commits[i].ComponentVersionIds).ToArray();
        var hashes = ends.Select(e => e.Key.Item3).Concat(starts.Select(s => s.Key.Item3)).Distinct().ToArray();
        var rows = (await db.Findings.AsNoTracking()
                .Where(f => builds.Contains(f.ComponentVersionId) && hashes.Contains(f.Hash))
                .Select(f => new { f.ComponentVersionId, f.Scanner, f.RuleId, f.Hash, f.FilePath, f.Line, f.Snippet })
                .ToListAsync(ct))
            .GroupBy(f => (f.Scanner, f.RuleId, f.Hash, w.IndexOfBuild[f.ComponentVersionId]))
            .ToDictionary(g => g.Key, g => g.First());

        var startsBy = starts.ToLookup(s => (s.C, s.Key.Item1, s.Key.Item2));
        foreach (var group in ends.GroupBy(e => (e.C, e.Key.Item1, e.Key.Item2)))
        {
            var gone = group
                .Where(e => rows.ContainsKey((e.Key.Item1, e.Key.Item2, e.Key.Item3, e.Last)))
                .ToList();
            // An identity a rescan of C dropped also "starts" on C — never its own replacement.
            var goneKeys = group.Select(e => e.Key).ToHashSet();
            var arrived = startsBy[group.Key]
                .Where(s => !goneKeys.Contains(s.Key) && rows.ContainsKey((s.Key.Item1, s.Key.Item2, s.Key.Item3, s.C)))
                .ToList();
            if (gone.Count == 0 || arrived.Count == 0) continue;

            var pairs = Reidentification.Match(
                gone.Select((e, i) =>
                {
                    var r = rows[(e.Key.Item1, e.Key.Item2, e.Key.Item3, e.Last)];
                    return new ReidCandidate($"g{i}", r.FilePath, r.Line, r.Snippet);
                }).ToList(),
                arrived.Select((s, i) =>
                {
                    var r = rows[(s.Key.Item1, s.Key.Item2, s.Key.Item3, s.C)];
                    return new ReidCandidate($"a{i}", r.FilePath, r.Line, r.Snippet);
                }).ToList());
            foreach (var (g, a) in pairs)
            {
                var old = gone[int.Parse(g.Key[1..], System.Globalization.CultureInfo.InvariantCulture)];
                var now = arrived[int.Parse(a.Key[1..], System.Globalization.CultureInfo.InvariantCulture)];
                tracked[old.Key].MovedTo[old.J] = a.Path is { } p ? (a.Line is { } l ? $"{p}:{l}" : p) : null;
                tracked[now.Key].InheritsFrom[now.J] = (tracked[old.Key], old.J);
            }
        }
    }

    /// <summary>
    /// For identities still reported on the newest commit: did a person dismiss them? A triage
    /// verdict (TFND-278) names who and why; failing that, the suppression that covers the row.
    /// </summary>
    private async Task DismissalsAsync(
        Guid projectId, Guid clientId, string category, Window w,
        Dictionary<(ScannerKind, string, string), Tracked> tracked,
        HashSet<(ScannerKind, string, string)> stillPresent, CancellationToken ct)
    {
        var verdicts = (await db.FindingTriages.AsNoTracking().Where(t => t.ProjectId == projectId).ToListAsync(ct))
            .ToDictionary(t => (t.Scanner, t.RuleId, t.Hash));
        var now = DateTimeOffset.UtcNow;
        foreach (var (key, t) in tracked)
            if (verdicts.TryGetValue(key, out var v) && v.State != TriageState.Open)
                t.Verdict = $"marked {TriageRules.Label(v.State)} by {v.SetByLogin}";

        if (stillPresent.Count == 0) return;
        var newest = w.Commits[^1].ComponentVersionIds.ToArray();
        var excluded = await CategoryFindingsQuery.Family(category, db.Findings.AsNoTracking()
                .Where(f => newest.Contains(f.ComponentVersionId)
                    && (f.Status == FindingStatus.Suppressed || f.Status == FindingStatus.Accepted)))!
            .Select(f => new { f.Id, f.Scanner, f.RuleId, f.Hash, f.FilePath, f.Status, f.Severity, f.SubCategory })
            .ToListAsync(ct);
        var excludedBy = excluded.ToLookup(f => (f.Scanner, f.RuleId, f.Hash));

        SuppressionPool? pool = null;
        Dictionary<Guid, string>? logins = null;
        foreach (var key in stillPresent)
        {
            var t = tracked[key];
            if (verdicts.TryGetValue(key, out var v) && TriageRules.Dismisses(v.State, v.DueAt, now))
            {
                t.Dismissal = new HistoryDismissal(TriageRules.Label(v.State), v.SetByLogin, v.Reason, v.SetAt);
                continue;
            }
            var row = excludedBy[key].FirstOrDefault();
            if (row is null) continue;
            if (row.Status == FindingStatus.Accepted)
            {
                t.Dismissal = new HistoryDismissal("accepted risk", null, null, null);
                continue;
            }

            // TFND-314: the same pool ingest dismisses with — plain suppressions and suppression sets —
            // so the history names the set and the entry that dismissed a row, not just "suppressed".
            pool ??= await Suppressions.SuppressionPools.LoadAsync(db, now, clientId: clientId, ct: ct);
            var target = new SuppressionTarget(clientId, projectId);
            var by = SuppressionMatcher.Explain(pool, target,
                new FindingFacts(row.Id, row.Scanner, row.RuleId, row.FilePath, row.Severity, row.SubCategory), now);
            if (by is not null)
            {
                var authors = pool.Suppressions.Select(p => p.CreatedByUserId).Concat(pool.Sets.Select(x => x.OwnerUserId)).Distinct().ToArray();
                logins ??= await db.Users.AsNoTracking()
                    .Where(u => authors.Contains(u.Id))
                    .ToDictionaryAsync(u => u.Id, u => u.Login, ct);
                t.Dismissal = by is { Set: { } set, Entry: { } entry }
                    ? new HistoryDismissal($"suppressed by set \"{set.Name}\"", logins.GetValueOrDefault(set.OwnerUserId),
                        $"{entry.Describe()} — {set.Justification}", set.ConfirmedAt ?? set.CreatedAt)
                    : new HistoryDismissal("suppressed", logins.GetValueOrDefault(by.Suppression!.CreatedByUserId),
                        by.Suppression.Reason, by.Suppression.CreatedAt);
            }
            else
            {
                t.Dismissal = new HistoryDismissal("suppressed", null, null, null);
            }
        }
    }

    /// <summary>
    /// Identities already present on the window's oldest commit were introduced earlier: find
    /// the first canonical build that carried them, so "first seen" is not the window's edge.
    /// </summary>
    private async Task IntroducedBeforeAsync(
        Guid projectId, Window w, Dictionary<(ScannerKind, string, string), Tracked> shown, CancellationToken ct)
    {
        var atEdge = shown.Where(kv => kv.Value.Intervals[0].First == 0).ToList();
        if (atEdge.Count == 0) return;
        var hashes = atEdge.Select(kv => kv.Key.Item3).Distinct().ToArray();
        var oldest = w.Oldest;
        var earliest = await (
                from f in db.Findings.AsNoTracking()
                join cv in CommitHistory.Canonical(db, projectId) on f.ComponentVersionId equals cv.Id
                where hashes.Contains(f.Hash) && cv.CreatedAt < oldest
                group cv by new { f.Scanner, f.RuleId, f.Hash } into g
                select new { g.Key.Scanner, g.Key.RuleId, g.Key.Hash, At = g.Min(c => c.CreatedAt) })
            .ToListAsync(ct);
        if (earliest.Count == 0) return;
        var shas = await ShasAtAsync(projectId, earliest.Select(e => e.At).ToArray(), ct);
        foreach (var e in earliest)
            if (shown.TryGetValue((e.Scanner, e.RuleId, e.Hash), out var t) && shas.TryGetValue(e.At.UtcDateTime, out var sha))
                t.IntroducedBefore = new HistoryCommit(sha, e.At);
    }

    private async Task<Dictionary<DateTime, string>> ShasAtAsync(Guid projectId, DateTimeOffset[] times, CancellationToken ct) =>
        (await CommitHistory.Canonical(db, projectId)
            .Where(cv => times.Contains(cv.CreatedAt))
            .Select(cv => new { cv.CreatedAt, cv.CommitSha })
            .ToListAsync(ct))
        .GroupBy(x => x.CreatedAt.UtcDateTime)
        .ToDictionary(g => g.Key, g => g.First().CommitSha!);

    // ---- CVEs --------------------------------------------------------------------------------

    /// <summary>
    /// CVE identity is (advisory, package NAME): a fix usually bumps the version, so keying on the
    /// versioned purl would read every upgrade as "fixed + new" — and a bump that leaves the CVE in
    /// place is the same finding continuing, not a new one.
    /// </summary>
    private async Task<(List<Tracked>, int)> CvesAsync(Guid projectId, Window w, CancellationToken ct)
    {
        var ids = w.Ids;
        var scanned = (await SucceededAsync(w, Sca, ct)).Select(s => s.Index).ToHashSet();

        var vulns = await db.Vulnerabilities.AsNoTracking()
            .Where(v => ids.Contains(v.SbomComponent!.SbomSnapshot!.ComponentVersionId))
            .Select(v => new
            {
                CvId = v.SbomComponent!.SbomSnapshot!.ComponentVersionId, v.AdvisoryId, v.Severity,
                v.SbomComponent.Name, v.SbomComponent.Version, v.ReferenceUrl, v.FixedInVersion,
            })
            .Distinct()
            .ToListAsync(ct);

        // osv-scanner runs record what each run reported (TFND-272), so a rescan of an unchanged
        // commit that stops reporting an advisory is visible even though the SBOM rows are replaced.
        var runs = (await db.ScanRuns.AsNoTracking()
                .Where(r => ids.Contains(r.ComponentVersionId) && Sca.Contains(r.Scanner)
                    && r.Status == ScanRunStatus.Succeeded && r.ReportedAdvisories != null)
                .Select(r => new { r.ComponentVersionId, r.CompletedAt, r.ReportedAdvisories })
                .ToListAsync(ct))
            .Select(r => new
            {
                Index = w.IndexOfBuild[r.ComponentVersionId], r.CompletedAt,
                Keys = r.ReportedAdvisories!.Select(ParseAdvisoryKey).OfType<CveKey>().ToHashSet(),
            })
            .GroupBy(r => r.Index)
            .ToDictionary(g => g.Key, g => g.OrderBy(r => r.CompletedAt).ToList());

        var present = vulns.Select(v => (Index: w.IndexOfBuild[v.CvId], Key: new CveKey(v.AdvisoryId, v.Name)))
            .ToHashSet();
        var keys = present.Select(p => p.Key)
            .Concat(runs.Values.SelectMany(rs => rs.SelectMany(r => r.Keys)))
            .ToHashSet();
        var latestRow = vulns
            .OrderBy(v => w.IndexOfBuild[v.CvId])
            .GroupBy(v => new CveKey(v.AdvisoryId, v.Name))
            .ToDictionary(g => g.Key, g => g.Last());

        var tracked = new List<Tracked>();
        foreach (var key in keys)
        {
            var t = new Tracked { Key = $"{key.Advisory}|{key.Package}", Timeline = new Sighting[w.Count] };
            string? lastVersion = null;
            for (var i = 0; i < w.Count; i++)
            {
                var here = present.Contains((i, key));
                if (!here && runs.TryGetValue(i, out var rs))
                {
                    var lastReporting = rs.FindLastIndex(r => r.Keys.Contains(key));
                    if (lastReporting == rs.Count - 1) here = true;
                    else if (lastReporting >= 0)
                    {
                        t.Timeline[i] = Sighting.DroppedOnRescan;
                        t.DropAt[i] = rs[lastReporting + 1].CompletedAt;
                        lastVersion = rs[lastReporting].Keys.First(k => k == key).Version ?? lastVersion;
                        continue;
                    }
                }
                t.Timeline[i] = here ? Sighting.Present : scanned.Contains(i) ? Sighting.Absent : Sighting.NotScanned;
                if (here && runs.TryGetValue(i, out var rr) && rr.SelectMany(r => r.Keys).FirstOrDefault(k => k == key) is { } rk)
                    lastVersion = rk.Version ?? lastVersion;
            }

            t.Title = key.Advisory;
            if (latestRow.TryGetValue(key, out var v))
            {
                t.Severity = v.Severity;
                t.ReferenceUrl = v.ReferenceUrl;
                t.Detail = $"{v.Name} {v.Version}";
                t.Note = v.FixedInVersion is { Length: > 0 } fx ? $"fixed in {fx}" : null;
            }
            else
            {
                t.Detail = lastVersion is null ? key.Package : $"{key.Package} {lastVersion}";
            }
            tracked.Add(t);
        }

        // Introduced before the window, and CVEs last seen before it.
        var oldest = w.Oldest;
        var before = await db.Vulnerabilities.AsNoTracking()
            .Where(v => v.SbomComponent!.SbomSnapshot!.ComponentVersion!.ProjectId == projectId
                && v.SbomComponent.SbomSnapshot.ComponentVersion.CommitSha != null
                && v.SbomComponent.SbomSnapshot.ComponentVersion.PullRequestRef == null
                && (v.SbomComponent.SbomSnapshot.ComponentVersion.BranchName == null
                    || v.SbomComponent.SbomSnapshot.ComponentVersion.BranchName == "main"
                    || v.SbomComponent.SbomSnapshot.ComponentVersion.BranchName == "master")
                && v.SbomComponent.SbomSnapshot.ComponentVersion.CreatedAt < oldest)
            .GroupBy(v => new { v.AdvisoryId, v.SbomComponent!.Name })
            .Select(g => new { g.Key.AdvisoryId, g.Key.Name, At = g.Min(v => v.SbomComponent!.SbomSnapshot!.ComponentVersion!.CreatedAt) })
            .ToListAsync(ct);
        var beforeByKey = before.ToDictionary(b => new CveKey(b.AdvisoryId, b.Name), b => b.At);
        await MarkIntroducedBeforeAsync(projectId, tracked, t => beforeByKey.GetValueOrDefault(ParseTrackedCve(t.Key)), ct);
        var older = beforeByKey.Keys.Count(k => !keys.Contains(k));
        return (tracked, older);
    }

    /// <summary>
    /// An advisory on a package, case-insensitive on the package (NuGet names are) — the version
    /// is carried for display and never compared.
    /// </summary>
    private sealed record CveKey(string Advisory, string Package, string? Version = null)
    {
        public bool Equals(CveKey? other) => other is not null
            && string.Equals(Advisory, other.Advisory, StringComparison.Ordinal)
            && string.Equals(Package, other.Package, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode() =>
            HashCode.Combine(Advisory, StringComparer.OrdinalIgnoreCase.GetHashCode(Package));
    }

    /// <summary>"&lt;id&gt; &lt;package&gt;@&lt;version&gt;" (OsvScannerJson.AdvisoryKey) → its parts.</summary>
    private static CveKey? ParseAdvisoryKey(string key)
    {
        var space = key.IndexOf(' ');
        if (space <= 0 || space == key.Length - 1) return null;
        var pkg = key[(space + 1)..];
        var at = pkg.LastIndexOf('@');
        return at > 0 ? new CveKey(key[..space], pkg[..at], pkg[(at + 1)..]) : new CveKey(key[..space], pkg);
    }

    private static CveKey ParseTrackedCve(string trackedKey)
    {
        var bar = trackedKey.IndexOf('|');
        return new CveKey(trackedKey[..bar], trackedKey[(bar + 1)..]);
    }

    /// <summary>Set IntroducedBefore on rows present on the window's first commit, from a first-seen time.</summary>
    private async Task MarkIntroducedBeforeAsync(
        Guid projectId, List<Tracked> tracked, Func<Tracked, DateTimeOffset> firstBefore, CancellationToken ct)
    {
        var atEdge = tracked
            .Where(t => t.Intervals is { Count: > 0 } iv && iv[0].First == 0)
            .Select(t => (Tracked: t, At: firstBefore(t)))
            .Where(x => x.At != default)
            .ToList();
        if (atEdge.Count == 0) return;
        var shas = await ShasAtAsync(projectId, atEdge.Select(x => x.At).Distinct().ToArray(), ct);
        foreach (var (t, at) in atEdge)
            if (shas.TryGetValue(at.UtcDateTime, out var sha)) t.IntroducedBefore = new HistoryCommit(sha, at);
    }

    // ---- failing tests -----------------------------------------------------------------------

    /// <summary>
    /// A test (assembly, class, name — the name carries any theory case) that failed and later
    /// PASSED. Skipped is not passed, and neither is "not in the run": a test that stopped being
    /// run, or a commit with no test run, says nothing about whether it was fixed.
    /// </summary>
    private async Task<(List<Tracked>, int)> TestsAsync(Guid projectId, Window w, CancellationToken ct)
    {
        var ids = w.Ids;
        var failed = await db.TestCaseResults.AsNoTracking()
            .Where(c => c.Outcome == TestOutcome.Failed && ids.Contains(c.Suite!.Report!.ComponentVersionId))
            .Select(c => new
            {
                CvId = c.Suite!.Report!.ComponentVersionId, c.Suite.AssemblyName, c.Suite.ClassName, c.Name,
                Error = c.ErrorMessage == null ? null : c.ErrorMessage.Substring(0, 300),
            })
            .ToListAsync(ct);

        var oldest = w.Oldest;
        var before = await db.TestCaseResults.AsNoTracking()
            .Where(c => c.Outcome == TestOutcome.Failed
                && c.Suite!.Report!.ComponentVersion!.ProjectId == projectId
                && c.Suite.Report.ComponentVersion.CommitSha != null
                && c.Suite.Report.ComponentVersion.PullRequestRef == null
                && (c.Suite.Report.ComponentVersion.BranchName == null
                    || c.Suite.Report.ComponentVersion.BranchName == "main"
                    || c.Suite.Report.ComponentVersion.BranchName == "master")
                && c.Suite.Report.ComponentVersion.CreatedAt < oldest)
            .GroupBy(c => new { c.Suite!.AssemblyName, c.Suite.ClassName, c.Name })
            .Select(g => new { g.Key.AssemblyName, g.Key.ClassName, g.Key.Name, At = g.Min(c => c.Suite!.Report!.ComponentVersion!.CreatedAt) })
            .ToListAsync(ct);
        var beforeByKey = before.ToDictionary(b => (b.AssemblyName, b.ClassName, b.Name), b => b.At);

        var keys = failed.Select(f => (f.AssemblyName, f.ClassName, f.Name)).ToHashSet();
        var older = beforeByKey.Keys.Count(k => !keys.Contains(k));
        if (keys.Count == 0) return ([], older);

        var names = keys.Select(k => k.Name).Distinct().ToArray();
        var passed = (await db.TestCaseResults.AsNoTracking()
                .Where(c => c.Outcome == TestOutcome.Passed && names.Contains(c.Name)
                    && ids.Contains(c.Suite!.Report!.ComponentVersionId))
                .Select(c => new { CvId = c.Suite!.Report!.ComponentVersionId, c.Suite.AssemblyName, c.Suite.ClassName, c.Name })
                .Distinct()
                .ToListAsync(ct))
            .Select(p => (Index: w.IndexOfBuild[p.CvId], Key: (p.AssemblyName, p.ClassName, p.Name)))
            .ToHashSet();
        var failedAt = failed.Select(f => (Index: w.IndexOfBuild[f.CvId], Key: (f.AssemblyName, f.ClassName, f.Name))).ToHashSet();
        var lastError = failed
            .OrderBy(f => w.IndexOfBuild[f.CvId])
            .GroupBy(f => (f.AssemblyName, f.ClassName, f.Name))
            .ToDictionary(g => g.Key, g => g.Last().Error);

        var tracked = new List<Tracked>();
        foreach (var key in keys)
        {
            var t = new Tracked
            {
                Key = $"{key.AssemblyName}|{key.ClassName}|{key.Name}",
                Timeline = new Sighting[w.Count],
                Title = $"{ShortClass(key.ClassName)}.{key.Name}",
                Detail = key.AssemblyName,
                Note = FirstLine(lastError.GetValueOrDefault(key)),
            };
            for (var i = 0; i < w.Count; i++)
                t.Timeline[i] = failedAt.Contains((i, key)) ? Sighting.Present
                    : passed.Contains((i, key)) ? Sighting.Absent
                    : Sighting.NotScanned;
            tracked.Add(t);
        }

        await MarkIntroducedBeforeAsync(projectId, tracked, t =>
        {
            var parts = t.Key.Split('|', 3);
            return beforeByKey.GetValueOrDefault((parts[0], parts[1], parts[2]));
        }, ct);
        return (tracked, older);
    }

    private static string ShortClass(string cls)
    {
        var dot = cls.LastIndexOf('.');
        return dot >= 0 ? cls[(dot + 1)..] : cls;
    }

    private static string? FirstLine(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var nl = s.IndexOfAny(['\r', '\n']);
        return (nl >= 0 ? s[..nl] : s).Trim();
    }
}
