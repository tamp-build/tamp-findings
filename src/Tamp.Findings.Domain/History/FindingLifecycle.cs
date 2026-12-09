namespace Tamp.Findings.Domain.History;

/// <summary>What one canonical commit says about one finding identity (TFND-284).</summary>
public enum Sighting
{
    /// <summary>
    /// The scanner that reports this identity did not run successfully on the commit
    /// (no scan, or only failed/skipped ones) — or, for a test, it was not run or was skipped.
    /// Says NOTHING about the finding: absence here is not a fix.
    /// </summary>
    NotScanned,

    /// <summary>The scanner ran successfully and did not report it (a test: it passed).</summary>
    Absent,

    /// <summary>Reported on the commit.</summary>
    Present,

    /// <summary>
    /// Reported on the commit and then NOT reported by a later rescan of the same commit
    /// (TFND-272) — the daily rescan is the fix, not a new commit.
    /// </summary>
    DroppedOnRescan,
}

/// <summary>How a stretch of presence ended.</summary>
public enum IntervalEnd
{
    /// <summary>Present on the newest commit in view: still there.</summary>
    StillPresent,
    /// <summary>A later commit's successful scan did not report it.</summary>
    Fixed,
    /// <summary>A later rescan of the same commit did not report it.</summary>
    FixedByRescan,
    /// <summary>Last seen on a commit after which the scanner never ran successfully again.</summary>
    NotRescanned,
}

/// <summary>
/// One stretch of presence, as commit indexes into the timeline (oldest = 0).
/// <paramref name="ResolvedAt"/> is the commit that resolved it — for a rescan, the commit
/// that was rescanned — and null while it is still present or unknown.
/// </summary>
public readonly record struct PresenceInterval(int First, int LastPresent, IntervalEnd End, int? ResolvedAt);

/// <summary>What a finding's history row says, once its intervals are known.</summary>
public enum HistoryKind
{
    /// <summary>Gone from a successful scan — fixed by a commit or by a rescan.</summary>
    Fixed,
    /// <summary>Still reported, but a person dismissed it (false positive, won't fix, suppressed…).</summary>
    Dismissed,
    /// <summary>Last seen on a commit no successful scan has looked at since — unknown, not fixed.</summary>
    NotRescanned,
    /// <summary>Was fixed, then came back and is present now: a regression, not a new finding.</summary>
    Reopened,
    /// <summary>
    /// Stopped under this identity because the same rule in the same file reappeared under a new
    /// one on the same commit (<see cref="Reidentification"/>) — a move, not a fix.
    /// </summary>
    Reidentified,
}

/// <summary>
/// The lifecycle of one finding identity across canonical commits (TFND-284), pure so the
/// rules can be read and tested without a database.
///
/// The rule that is easy to get wrong: a finding is FIXED only when a later scan that actually
/// SUCCEEDED does not report it. A commit with no scan, or a failed one, says nothing — treating
/// its silence as a fix is how one broken CI step "remediates" every finding at once (the
/// TFND-273 shape: a database-less run turned 819 tests into skips).
/// </summary>
public static class FindingLifecycle
{
    /// <summary>The stretches of presence in a timeline ordered oldest → newest.</summary>
    public static IReadOnlyList<PresenceInterval> Intervals(IReadOnlyList<Sighting> timeline)
    {
        var result = new List<PresenceInterval>();
        int? first = null;
        var last = -1;
        for (var i = 0; i < timeline.Count; i++)
        {
            switch (timeline[i])
            {
                case Sighting.Present:
                    first ??= i;
                    last = i;
                    break;
                case Sighting.DroppedOnRescan:
                    // Seen on this commit, then a rescan of it stopped reporting it.
                    result.Add(new PresenceInterval(first ?? i, i, IntervalEnd.FixedByRescan, i));
                    first = null;
                    break;
                case Sighting.Absent when first is { } f:
                    result.Add(new PresenceInterval(f, last, IntervalEnd.Fixed, i));
                    first = null;
                    break;
                // NotScanned (or Absent with nothing open) changes nothing.
            }
        }

        if (first is { } open)
            result.Add(new PresenceInterval(open, last,
                last == timeline.Count - 1 ? IntervalEnd.StillPresent : IntervalEnd.NotRescanned, null));
        return result;
    }

    /// <summary>
    /// The history row a finding gets, or null when it belongs in the CURRENT findings instead
    /// (present now, never fixed, not dismissed).
    ///
    /// <paramref name="dismissedNow"/> only matters while the finding is still reported: a
    /// dismissal is a person's call about something the scanner still sees, and must never be
    /// presented as a fix. Once a successful scan stops reporting it, it is fixed whatever its
    /// verdict was.
    /// </summary>
    public static HistoryKind? Classify(IReadOnlyList<PresenceInterval> intervals, bool dismissedNow)
    {
        if (intervals.Count == 0) return null;
        return intervals[^1].End switch
        {
            IntervalEnd.Fixed or IntervalEnd.FixedByRescan => HistoryKind.Fixed,
            IntervalEnd.NotRescanned => HistoryKind.NotRescanned,
            _ when dismissedNow => HistoryKind.Dismissed,
            _ when intervals.Count > 1 => HistoryKind.Reopened,
            _ => null,
        };
    }
}
