using Tamp.Findings.Web.Components.Primitives;

namespace Tamp.Findings.Integration.Tests;

/// <summary>TFND-269: the dated trend's geometry — time-proportional x, a rounded, labelled y.</summary>
public class TrendScaleTests
{
    [Fact]
    public void X_is_proportional_to_time_not_to_index()
    {
        // The ticket's live example: Oct 13, then three builds within 26 minutes on Oct 31.
        var first = new DateTimeOffset(2026, 10, 13, 22, 8, 0, TimeSpan.Zero);
        var last = new DateTimeOffset(2026, 12, 8, 22, 51, 0, TimeSpan.Zero);
        var a = TrendScale.X(new DateTimeOffset(2026, 10, 31, 15, 20, 0, TimeSpan.Zero), first, last);
        var b = TrendScale.X(new DateTimeOffset(2026, 10, 31, 15, 46, 0, TimeSpan.Zero), first, last);

        Assert.Equal(0, TrendScale.X(first, first, last));
        Assert.Equal(100, TrendScale.X(last, first, last));
        Assert.True(b - a < 0.5, $"26 minutes in 8 weeks should be a sliver, was {b - a:F2}%");
        Assert.Equal(50, TrendScale.X(first, first, first));   // one instant sits mid-plot
    }

    [Fact]
    public void Nice_rounds_the_domain_out_to_a_readable_step()
    {
        var (lo, hi, ticks) = TrendScale.Nice(15.2, 38.4, 3);
        Assert.Equal(10, lo);
        Assert.Equal(40, hi);
        Assert.Equal(new double[] { 10, 20, 30, 40 }, ticks);
    }

    [Fact]
    public void A_flat_series_still_gets_a_scale()
    {
        var (lo, hi, ticks) = TrendScale.Nice(2, 2);
        Assert.True(lo < 2 && hi > 2);
        Assert.True(ticks.Count >= 2);
    }

    [Fact]
    public void Y_grows_downward_and_a_small_wobble_stays_small_on_a_fixed_axis()
    {
        Assert.Equal(0, TrendScale.Y(100, 0, 100));
        Assert.Equal(100, TrendScale.Y(0, 0, 100));
        // 0.3 points on a 0–100 axis is 0.3% of the height — not the full plot the old sparkline drew.
        Assert.Equal(0.3, TrendScale.Y(95, 0, 100) - TrendScale.Y(95.3, 0, 100), 6);
        Assert.Equal(new double[] { 0, 25, 50, 75, 100 }, TrendScale.FixedTicks(0, 100, 4));
    }
}
