using Tamp.Findings.Domain.History;
using static Tamp.Findings.Domain.History.Sighting;

namespace Tamp.Findings.Domain.Tests;

/// <summary>
/// TFND-284: the rules that turn per-commit sightings into "fixed by", pure. The one that
/// matters: only a commit whose scan SUCCEEDED can fix anything — a broken CI step must not
/// mass-remediate every finding.
/// </summary>
public class FindingLifecycleTests
{
    private static IReadOnlyList<PresenceInterval> Run(params Sighting[] t) => FindingLifecycle.Intervals(t);

    [Fact]
    public void Absent_on_a_scanned_commit_is_the_fix()
    {
        var iv = Assert.Single(Run(Present, Present, Absent, Absent));
        Assert.Equal(new PresenceInterval(0, 1, IntervalEnd.Fixed, 2), iv);
        Assert.Equal(HistoryKind.Fixed, FindingLifecycle.Classify([iv], dismissedNow: false));
    }

    [Fact]
    public void Unscanned_commits_are_not_fixes_and_the_first_successful_scan_after_them_is()
    {
        var iv = Assert.Single(Run(Present, NotScanned, NotScanned, Absent));
        Assert.Equal(IntervalEnd.Fixed, iv.End);
        Assert.Equal(3, iv.ResolvedAt);
        Assert.Equal(0, iv.LastPresent);
    }

    [Fact]
    public void Never_rescanned_since_is_unknown_not_fixed()
    {
        var iv = Assert.Single(Run(NotScanned, Present, Present, NotScanned, NotScanned));
        Assert.Equal(new PresenceInterval(1, 2, IntervalEnd.NotRescanned, null), iv);
        Assert.Equal(HistoryKind.NotRescanned, FindingLifecycle.Classify([iv], dismissedNow: false));
    }

    [Fact]
    public void Present_on_the_newest_commit_is_current_not_history()
    {
        var iv = Run(Absent, Present, NotScanned, Present);
        Assert.Equal(IntervalEnd.StillPresent, Assert.Single(iv).End);
        Assert.Null(FindingLifecycle.Classify(iv, dismissedNow: false));
    }

    [Fact]
    public void A_dismissal_of_something_still_reported_is_dismissed_never_fixed()
    {
        var iv = Run(Present, Present);
        Assert.Equal(HistoryKind.Dismissed, FindingLifecycle.Classify(iv, dismissedNow: true));
    }

    [Fact]
    public void Once_a_successful_scan_stops_reporting_it_the_verdict_no_longer_matters()
    {
        var iv = Run(Present, Absent);
        Assert.Equal(HistoryKind.Fixed, FindingLifecycle.Classify(iv, dismissedNow: true));
    }

    [Fact]
    public void A_finding_that_comes_back_is_a_regression_with_both_stretches()
    {
        var iv = Run(Present, Absent, NotScanned, Present, Present);
        Assert.Equal(2, iv.Count);
        Assert.Equal(new PresenceInterval(0, 0, IntervalEnd.Fixed, 1), iv[0]);
        Assert.Equal(new PresenceInterval(3, 4, IntervalEnd.StillPresent, null), iv[1]);
        Assert.Equal(HistoryKind.Reopened, FindingLifecycle.Classify(iv, dismissedNow: false));

        var fixedAgain = Run(Present, Absent, Present, Absent);
        Assert.Equal(2, fixedAgain.Count);
        Assert.Equal(HistoryKind.Fixed, FindingLifecycle.Classify(fixedAgain, dismissedNow: false));
    }

    [Fact]
    public void A_rescan_that_stops_reporting_it_fixes_it_on_the_same_commit()
    {
        var iv = Assert.Single(Run(Present, DroppedOnRescan, Absent));
        Assert.Equal(new PresenceInterval(0, 1, IntervalEnd.FixedByRescan, 1), iv);

        // Found and dropped within one commit's rescans.
        var same = Assert.Single(Run(Absent, DroppedOnRescan));
        Assert.Equal(new PresenceInterval(1, 1, IntervalEnd.FixedByRescan, 1), same);
    }

    [Fact]
    public void Never_seen_has_no_history()
    {
        Assert.Empty(Run(NotScanned, Absent, Absent));
        Assert.Null(FindingLifecycle.Classify([], dismissedNow: true));
    }
}
