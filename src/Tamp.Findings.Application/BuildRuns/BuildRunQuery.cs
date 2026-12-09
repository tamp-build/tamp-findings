using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Data;

namespace Tamp.Findings.Application.BuildRuns;

/// <summary>
/// Read side of tamp build runs (TFND-292): what tamp-beacon's dashboard showed — pass/fail, how long a build
/// takes and which targets are slow — over a project's commit window.
///
/// One row per COMMIT, not per flavor build (TFND-271): a commit is ingested as up to four ComponentVersions
/// and tamp may post its runs against any of them, so all of a commit's runs hang under it, newest first
/// (the TFND-272 rescan pattern). The window is <see cref="CommitHistory"/>'s, so "N commits · Oct 13 → Dec 8"
/// means the same here as on every other history.
/// </summary>
public sealed class BuildRunQuery(FindingsDbContext db)
{
    /// <summary>Samples a target needs before its trend is judged — fewer and one noisy run decides it.</summary>
    public const int MinSamplesForTrend = 6;

    /// <summary>"Getting slower" means the later half's median is at least this much above the earlier half's…</summary>
    public const double SlowerRatio = 1.25;

    /// <summary>…and by at least this many milliseconds, so a 40 ms target doubling to 80 ms is not news.</summary>
    public const double MinSlowdownMs = 1000;

    /// <summary>
    /// Every canonical commit in the window with all of its runs. With <paramref name="includeTargetTimings"/>
    /// the per-target statistics are computed too (the full page); without, only what a summary needs.
    /// </summary>
    public async Task<BuildRunHistory> HistoryAsync(
        Guid projectId, DateTimeOffset? since = null, bool includeTargetTimings = true, CancellationToken ct = default)
    {
        var window = await CommitHistory.CanonicalCommitsAsync(db, projectId, since, ct);
        if (window.Commits.Count == 0) return new BuildRunHistory([], window.Since, false, []);
        var ids = window.AllComponentVersionIds.ToArray();

        var flavors = await db.ComponentVersions.AsNoTracking()
            .Where(cv => ids.Contains(cv.Id))
            .Select(cv => new { cv.Id, cv.Flavor })
            .ToDictionaryAsync(cv => cv.Id, cv => cv.Flavor, ct);

        var runs = await db.BuildRuns.AsNoTracking()
            .Where(r => ids.Contains(r.ComponentVersionId))
            .Select(r => new
            {
                r.Id, r.ComponentVersionId, r.RunId, r.Status, r.StartedAt, r.FinishedAt, r.DurationMs, r.ExitCode,
                r.FirstFailedTarget, r.Reason, r.RequestedTargets, r.TargetsTotal, r.Succeeded, r.Failed, r.Skipped,
                r.NotRun, r.Cancelled, r.IngestedAt, r.CiRunUrl,
            })
            .ToListAsync(ct);

        // A failed or incomplete run's reason lives on its targets. Only those runs' targets are needed for the
        // rows; the timings need every successful target, so the full page loads them all.
        var runIds = runs.Select(r => r.Id).ToArray();
        var unsuccessful = runs.Where(r => r.Status != BuildRunStatus.Succeeded).Select(r => r.Id).ToArray();
        var wanted = includeTargetTimings ? runIds : unsuccessful;
        var targets = wanted.Length == 0
            ? []
            : await db.BuildRunTargets.AsNoTracking()
                .Where(t => wanted.Contains(t.BuildRunId))
                .Select(t => new TargetRow(t.BuildRunId, t.Order, t.Name, t.Status, t.StartedAt, t.DurationMs, t.Reason))
                .ToListAsync(ct);
        var byRun = targets.GroupBy(t => t.RunId).ToDictionary(g => g.Key, g => g.OrderBy(t => t.Order).ToList());

        var views = runs.Select(r =>
        {
            var ts = byRun.GetValueOrDefault(r.Id) ?? [];
            var (failedTarget, failedStatus, failureReason) = Failure(r.Status, r.FirstFailedTarget, r.Reason, ts);
            return new BuildRunView(
                r.Id, r.ComponentVersionId, r.RunId, flavors.GetValueOrDefault(r.ComponentVersionId), r.Status,
                r.StartedAt ?? r.IngestedAt, r.FinishedAt, r.DurationMs, r.ExitCode, failedTarget, failedStatus, failureReason,
                r.RequestedTargets, r.TargetsTotal, r.Succeeded, r.Failed, r.Skipped, r.NotRun, r.Cancelled)
            { CiRunUrl = r.CiRunUrl };
        }).ToList();

        var commits = window.Commits.Select(c =>
        {
            var cvs = c.ComponentVersionIds.ToHashSet();
            return new CommitBuildRuns(c.CommitSha, c.BuiltAt,
                views.Where(v => cvs.Contains(v.ComponentVersionId))
                    .Select(v => v with { CommitSha = c.CommitSha })
                    .OrderByDescending(v => v.At).ToList());
        }).ToList();

        var at = views.ToDictionary(v => v.Id, v => v.At);
        var timings = includeTargetTimings ? Timings(targets, at) : [];
        return new BuildRunHistory(commits, window.Since, window.Truncated, timings);
    }

    private sealed record TargetRow(Guid RunId, int Order, string Name, string Status, DateTimeOffset? StartedAt, double? DurationMs, string? Reason);

    /// <summary>
    /// Which target stopped the run and why. tamp names the first failed target on build.finished; when it
    /// didn't (an incomplete stream never reaches build.finished) the targets say: the first that failed, or
    /// the one that started and never reported an end.
    /// </summary>
    private static (string? Target, string? TargetStatus, string? Reason) Failure(
        string status, string? firstFailed, string? runReason, IReadOnlyList<TargetRow> targets)
    {
        if (status == BuildRunStatus.Succeeded) return (null, null, null);
        TargetRow? First(string s) => targets.FirstOrDefault(x => x.Status == s);
        var t = firstFailed is not null
            ? targets.FirstOrDefault(x => x.Name == firstFailed)
            : status == BuildRunStatus.Incomplete
                ? First(TargetStatus.Incomplete) ?? First(TargetStatus.Failure)
                : First(TargetStatus.Failure) ?? First(TargetStatus.Incomplete) ?? First(TargetStatus.Cancelled);
        return (firstFailed ?? t?.Name, t?.Status ?? (firstFailed is null ? null : TargetStatus.Failure), t?.Reason ?? runReason);
    }

    // Successful targets only: a failing target's time-to-fail says nothing about how long the work takes.
    private static List<TargetTiming> Timings(IEnumerable<TargetRow> targets, IReadOnlyDictionary<Guid, DateTimeOffset> runAt) =>
        targets
            .Where(t => t.Status == TargetStatus.Success && t.DurationMs is not null)
            .GroupBy(t => t.Name, StringComparer.Ordinal)
            .Select(g =>
            {
                var chronological = g
                    .OrderBy(t => t.StartedAt ?? runAt.GetValueOrDefault(t.RunId))
                    .Select(t => t.DurationMs!.Value)
                    .ToArray();
                var (earlier, later) = Halves(chronological);
                return new TargetTiming(g.Key, chronological.Length,
                    Percentile(chronological, 0.5), Percentile(chronological, 0.9), chronological.Max(), earlier, later);
            })
            .ToList();

    /// <summary>
    /// The medians of the earlier and later halves of a chronological series (the middle sample of an odd count
    /// belongs to neither), or nulls below <see cref="MinSamplesForTrend"/>. Halves rather than first-vs-last:
    /// one slow run on a busy agent must not read as a regression.
    /// </summary>
    public static (double? Earlier, double? Later) Halves(IReadOnlyList<double> chronological)
    {
        if (chronological.Count < MinSamplesForTrend) return (null, null);
        var half = chronological.Count / 2;
        return (Percentile(chronological.Take(half).ToArray(), 0.5),
                Percentile(chronological.Skip(chronological.Count - half).ToArray(), 0.5));
    }

    /// <summary>Linear-interpolated percentile (the spreadsheet PERCENTILE.INC), <paramref name="p"/> in 0–1.</summary>
    public static double Percentile(IReadOnlyCollection<double> values, double p)
    {
        if (values.Count == 0) return double.NaN;
        var sorted = values.Order().ToArray();
        var rank = Math.Clamp(p, 0, 1) * (sorted.Length - 1);
        var lo = (int)Math.Floor(rank);
        var hi = (int)Math.Ceiling(rank);
        return sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo);
    }

    /// <summary>True when a later median is slower than an earlier one by both <see cref="SlowerRatio"/> and <see cref="MinSlowdownMs"/>.</summary>
    public static bool IsSlower(double? earlier, double? later) =>
        earlier is { } e && later is { } l && l >= e * SlowerRatio && l - e >= MinSlowdownMs;

    /// <summary>"850 ms", "42 s", "3 min 05 s", "1 h 02 min" — a duration as a person reads it.</summary>
    public static string FormatDuration(double? ms)
    {
        if (ms is not { } v || double.IsNaN(v)) return "—";
        if (v < 1000) return $"{v.ToString("0", CultureInfo.InvariantCulture)} ms";
        var t = TimeSpan.FromMilliseconds(v);
        if (t.TotalSeconds < 60) return $"{t.TotalSeconds.ToString(t.TotalSeconds < 10 ? "0.0" : "0", CultureInfo.InvariantCulture)} s";
        if (t.TotalMinutes < 60) return $"{(int)t.TotalMinutes} min {t.Seconds:00} s";
        return $"{(int)t.TotalHours} h {t.Minutes:00} min";
    }
}

/// <summary>tamp's build.finished statuses, plus findings' own "incomplete" for a stream with none.</summary>
public static class BuildRunStatus
{
    public const string Succeeded = "succeeded";
    public const string Failed = "failed";
    public const string Cancelled = "cancelled";
    public const string Incomplete = "incomplete";
}

/// <summary>tamp's target.finished statuses, plus "incomplete" for a target that started and never ended.</summary>
public static class TargetStatus
{
    public const string Success = "success";
    public const string Failure = "failure";
    public const string Skipped = "skipped";
    public const string NotRun = "not_run";
    public const string Cancelled = "cancelled";
    public const string Incomplete = "incomplete";
}

/// <summary>One tamp invocation, as the history shows it.</summary>
/// <param name="At">When it started; when the stream never said, when it was ingested.</param>
/// <param name="FailedTarget">The target that stopped a failed, cancelled or incomplete run, when known.</param>
/// <param name="FailedTargetStatus">That target's own status (failure, incomplete, cancelled).</param>
/// <param name="FailureReason">That target's reason (or the run's own), when known.</param>
public sealed record BuildRunView(
    Guid Id, Guid ComponentVersionId, string RunId, string? Flavor, string Status, DateTimeOffset At,
    DateTimeOffset? FinishedAt, double? DurationMs, int? ExitCode, string? FailedTarget, string? FailedTargetStatus, string? FailureReason,
    IReadOnlyList<string> RequestedTargets, int TargetsTotal, int Succeeded, int Failed, int Skipped, int NotRun, int Cancelled)
{
    /// <summary>The commit this run built.</summary>
    public string CommitSha { get; init; } = "";

    /// <summary>The CI run that produced this run (TFND-297), as validated at ingest; null when none was sent.</summary>
    public string? CiRunUrl { get; init; }

    /// <summary>Only an explicit "succeeded" is success. Incomplete, cancelled and anything unrecognised are not.</summary>
    public bool IsSuccess => Status == BuildRunStatus.Succeeded;

    public bool IsIncomplete => Status == BuildRunStatus.Incomplete;

    /// <summary>The status written out: "Succeeded", "Failed", "Cancelled", "Incomplete", or tamp's own word.</summary>
    public string Outcome => Status switch
    {
        BuildRunStatus.Succeeded => "Succeeded",
        BuildRunStatus.Failed => "Failed",
        BuildRunStatus.Cancelled => "Cancelled",
        BuildRunStatus.Incomplete => "Incomplete",
        "" => "Unknown",
        _ => Status,
    };

    /// <summary>"Ci, Dogfood" — what tamp was asked to build; the trend can be split by it.</summary>
    public string Requested => RequestedTargets.Count == 0 ? "(default)" : string.Join(", ", RequestedTargets);

    /// <summary>
    /// The one line a reader needs about a run that did not succeed: which target stopped it and why. An
    /// incomplete run says it never reported an outcome, so it can never be read as a pass.
    /// </summary>
    public string? Explanation
    {
        get
        {
            if (IsSuccess) return null;
            var reason = string.IsNullOrWhiteSpace(FailureReason) ? null : FailureReason.Trim();
            return Status switch
            {
                BuildRunStatus.Failed => FailedTarget is { } f
                    ? $"{f} failed{(reason is null ? "" : $": {reason}")}"
                    : reason ?? "Failed — no target was named",
                BuildRunStatus.Incomplete => "No outcome reported — the run stopped before tamp's build.finished"
                    + (FailedTarget is { } i ? (FailedTargetStatus == TargetStatus.Failure ? $"; {i} failed" : $"; {i} never finished") : "")
                    + (reason is null ? "" : $" ({reason})"),
                BuildRunStatus.Cancelled => "Cancelled" + (FailedTarget is { } c ? $" during {c}" : "") + (reason is null ? "" : $": {reason}"),
                _ => reason ?? $"Status \"{Status}\" — not a success",
            };
        }
    }
}

/// <summary>A commit and every run of it across its builds, newest first.</summary>
public sealed record CommitBuildRuns(string CommitSha, DateTimeOffset BuiltAt, IReadOnlyList<BuildRunView> Runs)
{
    public BuildRunView? Latest => Runs.Count == 0 ? null : Runs[0];

    /// <summary>"ran once, Dec 8" · "ran 3× Dec 3 – Dec 8, all succeeded" · "ran 4× Dec 3 – Dec 8; 1 failed, 1 incomplete".</summary>
    public string Summary()
    {
        if (Runs.Count == 0) return "no build run recorded";
        var n = Runs.Count;
        var span = n == 1 ? $"ran once, {Day(Runs[0].At)}" : $"ran {n}× {Day(Runs[^1].At)} – {Day(Runs[0].At)}";
        // Always in the same order — failed, incomplete, cancelled, then anything else — so rows compare.
        var bad = Runs.Where(r => !r.IsSuccess)
            .GroupBy(r => r.Outcome.ToLowerInvariant())
            .OrderBy(g => g.Key switch { "failed" => 0, "incomplete" => 1, "cancelled" => 2, _ => 3 })
            .ThenBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => $"{g.Count()} {g.Key}")
            .ToList();
        if (bad.Count == 0) return span + (n == 1 ? "" : ", all succeeded");
        return span + "; " + string.Join(", ", bad);
    }

    private static string Day(DateTimeOffset d) => d.ToUniversalTime().ToString("MMM d", CultureInfo.InvariantCulture);
}

/// <summary>How long one target takes, from its successful runs in the window.</summary>
/// <param name="EarlierMedianMs">Median of the earlier half of the samples; null below <see cref="BuildRunQuery.MinSamplesForTrend"/>.</param>
/// <param name="LaterMedianMs">Median of the later half.</param>
public sealed record TargetTiming(
    string Name, int Samples, double MedianMs, double P90Ms, double MaxMs, double? EarlierMedianMs, double? LaterMedianMs)
{
    public bool GettingSlower => BuildRunQuery.IsSlower(EarlierMedianMs, LaterMedianMs);

    /// <summary>Later median over earlier, as a fraction (0.4 = 40% slower); null when there are too few samples.</summary>
    public double? Change => EarlierMedianMs is > 0 && LaterMedianMs is { } l ? l / EarlierMedianMs.Value - 1 : null;
}

/// <summary>A project's build runs over the commit window.</summary>
public sealed record BuildRunHistory(
    IReadOnlyList<CommitBuildRuns> Commits, DateTimeOffset Since, bool Truncated, IReadOnlyList<TargetTiming> Targets)
{
    public IReadOnlyList<BuildRunView> Runs => Commits.SelectMany(c => c.Runs).OrderByDescending(r => r.At).ToList();

    public bool HasRuns => Commits.Any(c => c.Runs.Count > 0);

    public int Count(string status) => Commits.Sum(c => c.Runs.Count(r => r.Status == status));

    /// <summary>Runs whose status is none of tamp's known words — counted so they cannot vanish into "succeeded".</summary>
    public int Other => Commits.Sum(c => c.Runs.Count(r => r.Status is not (BuildRunStatus.Succeeded or BuildRunStatus.Failed
        or BuildRunStatus.Cancelled or BuildRunStatus.Incomplete)));

    /// <summary>Slowest first, by median.</summary>
    public IReadOnlyList<TargetTiming> Slowest => Targets.OrderByDescending(t => t.MedianMs).ThenBy(t => t.Name, StringComparer.Ordinal).ToList();

    /// <summary>Targets whose later runs are clearly slower than their earlier ones, biggest change first.</summary>
    public IReadOnlyList<TargetTiming> Slowing => Targets.Where(t => t.GettingSlower).OrderByDescending(t => t.Change).ToList();

    /// <summary>The distinct requested-target sets, most-run first — the trend's split.</summary>
    public IReadOnlyList<string> Invocations => Runs.GroupBy(r => r.Requested, StringComparer.Ordinal)
        .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.Ordinal).Select(g => g.Key).ToList();
}
