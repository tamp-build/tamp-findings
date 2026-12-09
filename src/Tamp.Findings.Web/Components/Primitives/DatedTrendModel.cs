namespace Tamp.Findings.Web.Components.Primitives;

/// <summary>One measured value of a series: a commit, when it was built, and the number.</summary>
/// <param name="Id">
/// Set when a commit has several points — one per build run (TFND-292). Each distinct id is its own x
/// position; without one, a point is its commit.
/// </param>
public sealed record TrendDatum(DateTimeOffset At, string Sha, double Value, string? Id = null)
{
    /// <summary>What makes this an x position of its own: the run when there is one, else the commit.</summary>
    public string Key => Id ?? Sha;
}

/// <summary>
/// A named line on a <see cref="DatedTrend"/>. Colour is the series' identity only — text
/// never wears it (dataviz rule: labels use text tokens, the mark beside them carries the hue).
/// </summary>
public sealed record TrendSeries(string Name, string Color, IReadOnlyList<TrendDatum> Points);

/// <summary>
/// A horizontal line the reader should judge the series against — a gate threshold, for
/// instance. Drawn recessive and always labelled, so it never reads as data.
/// </summary>
public sealed record TrendReference(string Label, double Value);

/// <summary>
/// Pure geometry for <see cref="DatedTrend"/>, kept out of the Razor file so it is testable
/// without rendering: time-proportional x, a "nice" y scale with readable ticks.
/// </summary>
public static class TrendScale
{
    /// <summary>
    /// X position in percent of the plot width, proportional to TIME between the first and
    /// last commit (TFND-269: index spacing gave an 18-day gap and a 9-minute gap the same
    /// width). A single instant sits in the middle.
    /// </summary>
    public static double X(DateTimeOffset at, DateTimeOffset first, DateTimeOffset last)
    {
        var span = (last - first).TotalSeconds;
        return span <= 0 ? 50 : Math.Clamp((at - first).TotalSeconds / span * 100, 0, 100);
    }

    /// <summary>Y position in percent from the TOP of the plot (SVG and CSS both grow downward).</summary>
    public static double Y(double v, double lo, double hi) =>
        hi - lo <= 0 ? 50 : Math.Clamp((hi - v) / (hi - lo) * 100, 0, 100);

    /// <summary>
    /// A domain rounded out to a 1/2/2.5/5 × 10ⁿ step, with its ticks. The old sparkline
    /// normalised min→max with no scale, so a 0.3-point wobble filled the full height and
    /// looked like a cliff; a labelled, rounded axis shows how big a move really is.
    /// </summary>
    public static (double Lo, double Hi, IReadOnlyList<double> Ticks) Nice(double min, double max, int targetTicks = 3)
    {
        if (double.IsNaN(min) || double.IsNaN(max)) (min, max) = (0, 1);
        if (max - min < 1e-9)
        {
            // A flat series still needs a scale; give it one either side rather than a zero span.
            var pad = Math.Max(1, Math.Abs(min) * 0.1);
            (min, max) = (min - pad, max + pad);
        }
        var raw = (max - min) / Math.Max(1, targetTicks);
        var mag = Math.Pow(10, Math.Floor(Math.Log10(raw)));
        var norm = raw / mag;
        var step = (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10) * mag;
        var lo = Math.Floor(min / step) * step;
        var hi = Math.Ceiling(max / step) * step;
        var ticks = new List<double>();
        for (var t = lo; t <= hi + step / 2; t += step) ticks.Add(Math.Round(t, 6));
        return (lo, hi, ticks);
    }

    /// <summary>Ticks across a fixed domain (e.g. 0–100%).</summary>
    public static IReadOnlyList<double> FixedTicks(double lo, double hi, int targetTicks) =>
        Nice(lo, hi, targetTicks).Ticks.Where(t => t >= lo - 1e-9 && t <= hi + 1e-9).ToArray();
}
