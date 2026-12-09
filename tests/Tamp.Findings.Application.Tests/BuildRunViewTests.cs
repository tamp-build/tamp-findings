using Tamp.Findings.Application.BuildRuns;

namespace Tamp.Findings.Application.Tests;

// TFND-292: the arithmetic and wording behind the build history, without a database.
public class BuildRunViewTests
{
    private static BuildRunView View(string status, string? target = null, string? targetStatus = null, string? reason = null,
        IReadOnlyList<string>? requested = null, DateTimeOffset? at = null) =>
        new(Guid.NewGuid(), Guid.NewGuid(), "r", null, status, at ?? DateTimeOffset.UnixEpoch, null, null, null,
            target, targetStatus, reason, requested ?? [], 0, 0, 0, 0, 0, 0);

    [Theory]
    [InlineData(0.5, 2.5)]
    [InlineData(0.0, 1)]
    [InlineData(1.0, 4)]
    [InlineData(0.9, 3.7)]
    public void Percentile_interpolates_between_ranks(double p, double expected) =>
        Assert.Equal(expected, BuildRunQuery.Percentile([4, 1, 3, 2], p), 6);

    [Fact]
    public void Percentile_of_nothing_is_not_a_number() =>
        Assert.True(double.IsNaN(BuildRunQuery.Percentile([], 0.5)));

    [Fact]
    public void Halves_need_enough_samples_and_ignore_the_middle_of_an_odd_count()
    {
        Assert.Equal(((double?)null, (double?)null), BuildRunQuery.Halves([1, 2, 3, 4, 5]));
        // 7 samples: earlier = 1,2,3 · later = 5,6,7; the 4th belongs to neither.
        Assert.Equal(((double?)2, (double?)6), BuildRunQuery.Halves([1, 2, 3, 100, 5, 6, 7]));
    }

    [Theory]
    [InlineData(10_000d, 12_500d, true)]
    [InlineData(10_000d, 12_000d, false)]    // under the ratio
    [InlineData(1_000d, 1_900d, false)]      // +90%, but under a second
    [InlineData(null, 20_000d, false)]
    public void Slower_needs_both_the_ratio_and_the_absolute_step(double? earlier, double later, bool slower) =>
        Assert.Equal(slower, BuildRunQuery.IsSlower(earlier, later));

    [Theory]
    [InlineData(null, "—")]
    [InlineData(double.NaN, "—")]
    [InlineData(850d, "850 ms")]
    [InlineData(4_260d, "4.3 s")]
    [InlineData(42_000d, "42 s")]
    [InlineData(185_000d, "3 min 05 s")]
    [InlineData(3_720_000d, "1 h 02 min")]
    public void Durations_read_the_way_a_person_says_them(double? ms, string expected) =>
        Assert.Equal(expected, BuildRunQuery.FormatDuration(ms));

    [Fact]
    public void Only_succeeded_is_success_and_every_other_status_explains_itself()
    {
        var ok = View(BuildRunStatus.Succeeded);
        Assert.True(ok.IsSuccess);
        Assert.Null(ok.Explanation);
        Assert.Equal("Succeeded", ok.Outcome);

        Assert.Equal("Failed — no target was named", View(BuildRunStatus.Failed).Explanation);
        Assert.Equal("exit 2", View(BuildRunStatus.Failed, reason: " exit 2 ").Explanation);
        Assert.Equal("Compile failed", View(BuildRunStatus.Failed, "Compile", TargetStatus.Failure).Explanation);
        Assert.Equal("No outcome reported — the run stopped before tamp's build.finished", View(BuildRunStatus.Incomplete).Explanation);
        Assert.Equal("Cancelled", View(BuildRunStatus.Cancelled).Explanation);
        Assert.Equal("Cancelled", View(BuildRunStatus.Cancelled).Outcome);

        var blank = View("");
        Assert.False(blank.IsSuccess);
        Assert.Equal("Unknown", blank.Outcome);
        Assert.Equal("Status \"\" — not a success", blank.Explanation);
    }

    [Fact]
    public void Requested_targets_name_the_invocation()
    {
        Assert.Equal("(default)", View(BuildRunStatus.Succeeded).Requested);
        Assert.Equal("Ci, Dogfood", View(BuildRunStatus.Succeeded, requested: ["Ci", "Dogfood"]).Requested);
    }

    [Fact]
    public void A_commit_summary_says_how_often_it_ran_and_what_did_not_pass()
    {
        var d1 = new DateTimeOffset(2026, 12, 3, 9, 0, 0, TimeSpan.Zero);
        var d2 = new DateTimeOffset(2026, 12, 8, 9, 0, 0, TimeSpan.Zero);
        Assert.Equal("ran once, Dec 8", new CommitBuildRuns("s", d1, [View(BuildRunStatus.Succeeded, at: d2)]).Summary());
        Assert.Equal("ran 2× Dec 3 – Dec 8, all succeeded", new CommitBuildRuns("s", d1,
            [View(BuildRunStatus.Succeeded, at: d2), View(BuildRunStatus.Succeeded, at: d1)]).Summary());
        Assert.Equal("ran once, Dec 3; 1 incomplete", new CommitBuildRuns("s", d1, [View(BuildRunStatus.Incomplete, at: d1)]).Summary());
    }

    [Fact]
    public void Invocations_are_ordered_by_how_often_they_ran()
    {
        var h = new BuildRunHistory(
        [
            new CommitBuildRuns("a", DateTimeOffset.UnixEpoch,
            [
                View(BuildRunStatus.Succeeded, requested: ["Dogfood"]),
                View(BuildRunStatus.Succeeded, requested: ["Ci"]),
                View(BuildRunStatus.Failed, requested: ["Ci"]),
            ]),
        ], DateTimeOffset.UnixEpoch, false, []);

        Assert.Equal(["Ci", "Dogfood"], h.Invocations);
    }
}
