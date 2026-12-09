using System.Globalization;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// The project hub's build-activity heatmap, bucketed (TFND-268).
///
/// A cell counts canonical COMMITS by the day each was first ingested — the
/// <see cref="CommitHistory"/> unit, not <c>ComponentVersion</c> rows. A commit
/// is posted as up to four flavors, so counting rows would quadruple
/// tamp-findings against a project that posts one, and the shading is
/// relative per project anyway (Scott, 2026-12-08: a cell is build activity,
/// one per commit).
///
/// The unit adapts to cadence. A day-per-cell year is ~53 columns, too wide for
/// the header at the ADR 0003 1180px floor and mostly empty for a project that
/// builds a few days a week. So a project that builds on at least
/// <see cref="DailyCadence"/> of the days it has existed (in the last 90) gets
/// GitHub's 7 × 26-week day grid; everything else gets a week per cell, laid out
/// as week-of-month × month over twelve months. Both are ~26 columns' worth of
/// width, so the header does not change shape between projects. At the time of
/// writing both live projects are weekly: tamp-findings built on 12 of 72 days
/// (17%), tamp-core on 17 of 70 (24%).
///
/// Dates are UTC days: the hub is server-rendered and knows no reader zone.
///
/// Pure — no database — so the unit choice and the shading are tested directly.
/// </summary>
public static class BuildActivity
{
    /// <summary>Share of observed days with a build at which the grid switches to a day per cell.</summary>
    public const double DailyCadence = 0.30;

    /// <summary>How far back cadence is measured.</summary>
    public const int CadenceDays = 90;

    /// <summary>
    /// Below this many active weeks a project is "new": a burst of daily builds
    /// in its first fortnight is not a cadence, and a day grid would be six
    /// months of empty cells around it.
    /// </summary>
    public const int MinActiveWeeksForDaily = 4;

    public const int DailyWeeks = 26;
    public const int WeeklyMonths = 12;

    public enum ActivityUnit { Day, Week }

    /// <summary>
    /// <see cref="Counted"/>: a bucket the project could have built in, zero or not.
    /// <see cref="BeforeFirstBuild"/>: the project had never been ingested yet —
    /// drawn hollow, because "no builds" there is not inactivity, it is no data.
    /// </summary>
    public enum CellState { Counted, BeforeFirstBuild }

    /// <param name="Level">0 = none, 1–4 = quartile of this project's non-zero cells.</param>
    public sealed record ActivityCell(int Row, int Column, DateOnly From, DateOnly To, int Count, int Level, CellState State);

    public sealed record AxisLabel(int Index, string Text);

    /// <param name="Range">The counts this level covers ("1", "2–3"), or null when no cell lands on it.</param>
    public sealed record LegendStep(int Level, string? Range);

    public sealed record ActivityGrid(
        ActivityUnit Unit,
        int Rows,
        int Columns,
        IReadOnlyList<ActivityCell> Cells,
        IReadOnlyList<AxisLabel> ColumnLabels,
        IReadOnlyList<AxisLabel> RowLabels,
        IReadOnlyList<LegendStep> Legend,
        DateOnly From,
        DateOnly To,
        int Total,
        int ActiveCells,
        DateOnly? FirstBuild,
        double Cadence);

    /// <summary>
    /// The earliest day either layout can show — what the caller must fetch from.
    /// The weekly grid reaches further back, and it also covers the cadence window.
    /// </summary>
    public static DateOnly FetchFrom(DateOnly today) => WeeklyColumnMondays(today)[0][0];

    /// <summary>Builds the grid from each canonical commit's first-ingest time.</summary>
    /// <param name="commitTimes">First-ingest time of each canonical commit; anything outside the grid is ignored.</param>
    /// <param name="firstBuild">The project's first canonical ingest ever, or null if it has none.</param>
    /// <param name="today">The current UTC day — the last cell.</param>
    public static ActivityGrid Build(IEnumerable<DateTimeOffset> commitTimes, DateTimeOffset? firstBuild, DateOnly today)
    {
        var days = commitTimes.Select(t => DateOnly.FromDateTime(t.UtcDateTime)).Where(d => d <= today).ToArray();
        var first = firstBuild is { } fb ? DateOnly.FromDateTime(fb.UtcDateTime) : (DateOnly?)null;
        // A commit dated before the recorded first build cannot happen, but trust the data over the bound.
        if (days.Length > 0 && (first is null || days.Min() < first)) first = days.Min();

        var cadence = Cadence(days, first, today);
        var unit = ChooseUnit(days, first, today);

        var perDay = days.GroupBy(d => d).ToDictionary(g => g.Key, g => g.Count());
        var slots = unit == ActivityUnit.Day ? DailySlots(today) : WeeklySlots(today);

        var counted = slots.Select(s =>
        {
            var state = first is { } f && s.To >= f ? CellState.Counted : CellState.BeforeFirstBuild;
            var n = 0;
            for (var d = s.From; d <= s.To; d = d.AddDays(1))
                n += perDay.GetValueOrDefault(d);
            return (s, state, n);
        }).ToArray();

        var thresholds = Thresholds(counted.Where(c => c.n > 0).Select(c => c.n));
        var cells = counted
            .Select(c => new ActivityCell(c.s.Row, c.s.Column, c.s.From, c.s.To, c.n, LevelOf(c.n, thresholds), c.state))
            .ToArray();

        var (rows, cols, colLabels, rowLabels) = unit == ActivityUnit.Day
            ? (7, DailyWeeks, DailyColumnLabels(today), (IReadOnlyList<AxisLabel>)[new(0, "Mon"), new(2, "Wed"), new(4, "Fri")])
            : (5, WeeklyMonths, WeeklyColumnLabels(today), (IReadOnlyList<AxisLabel>)[]);

        return new ActivityGrid(unit, rows, cols, cells, colLabels, rowLabels, Legend(cells, thresholds),
            cells.Min(c => c.From), today,
            cells.Sum(c => c.Count), cells.Count(c => c.Count > 0), first, cadence);
    }

    /// <summary>Share of days with a build over the last <see cref="CadenceDays"/>, or since the first build if later.</summary>
    public static double Cadence(IReadOnlyCollection<DateOnly> commitDays, DateOnly? firstBuild, DateOnly today)
    {
        if (firstBuild is not { } first) return 0;
        var observed = Math.Clamp(today.DayNumber - first.DayNumber + 1, 1, CadenceDays);
        var from = today.AddDays(-(observed - 1));
        var active = commitDays.Where(d => d >= from && d <= today).Distinct().Count();
        return (double)active / observed;
    }

    public static ActivityUnit ChooseUnit(IReadOnlyCollection<DateOnly> commitDays, DateOnly? firstBuild, DateOnly today)
    {
        var activeWeeks = commitDays.Select(MondayOf).Distinct().Count();
        return activeWeeks >= MinActiveWeeksForDaily && Cadence(commitDays, firstBuild, today) >= DailyCadence
            ? ActivityUnit.Day
            : ActivityUnit.Week;
    }

    /// <summary>
    /// Upper bounds of levels 1–3: the 25th, 50th and 75th percentile (nearest rank)
    /// of the non-zero counts. Relative per project, not fixed: tamp-findings'
    /// busiest week is 80 commits and tamp-core's 13, and one fixed scale would
    /// make one of them all-dark or all-bright.
    /// </summary>
    public static int[] Thresholds(IEnumerable<int> nonZeroCounts)
    {
        var sorted = nonZeroCounts.Where(n => n > 0).Order().ToArray();
        if (sorted.Length == 0) return [];
        int Rank(double p) => sorted[Math.Max(0, (int)Math.Ceiling(p * sorted.Length) - 1)];
        return [Rank(0.25), Rank(0.50), Rank(0.75)];
    }

    public static int LevelOf(int count, int[] thresholds)
    {
        if (count <= 0) return 0;
        if (thresholds.Length == 0) return 4;
        for (var i = 0; i < thresholds.Length; i++)
            if (count <= thresholds[i]) return i + 1;
        return 4;
    }

    private static IReadOnlyList<LegendStep> Legend(IReadOnlyList<ActivityCell> cells, int[] thresholds)
    {
        var steps = new List<LegendStep> { new(0, "0") };
        for (var level = 1; level <= 4; level++)
        {
            var at = cells.Where(c => c.Level == level).Select(c => c.Count).ToArray();
            steps.Add(new LegendStep(level, at.Length == 0 ? null : Span(at.Min(), at.Max())));
        }
        return steps;

        static string Span(int lo, int hi) => lo == hi ? lo.ToString(CultureInfo.InvariantCulture) : $"{lo}–{hi}";
    }

    private sealed record Slot(int Row, int Column, DateOnly From, DateOnly To);

    private static DateOnly MondayOf(DateOnly d) => d.AddDays(-(((int)d.DayOfWeek + 6) % 7));

    // GitHub's layout: a column per Monday-started week, a row per weekday, today in the last column.
    private static IEnumerable<Slot> DailySlots(DateOnly today)
    {
        var start = MondayOf(today).AddDays(-7 * (DailyWeeks - 1));
        for (var c = 0; c < DailyWeeks; c++)
            for (var r = 0; r < 7; r++)
            {
                var d = start.AddDays(7 * c + r);
                if (d > today) yield break;   // the rest of this week has not happened
                yield return new Slot(r, c, d, d);
            }
    }

    private static IReadOnlyList<AxisLabel> DailyColumnLabels(DateOnly today)
    {
        var start = MondayOf(today).AddDays(-7 * (DailyWeeks - 1));
        var labels = new List<AxisLabel>();
        for (var c = 0; c < DailyWeeks; c++)
        {
            var monday = start.AddDays(7 * c);
            if (c == 0 || monday.Month != monday.AddDays(-7).Month)
                labels.Add(new AxisLabel(c, Mmm(monday)));
        }
        // The partial month at the left edge would collide with the next label.
        if (labels.Count > 1 && labels[1].Index - labels[0].Index < 3) labels.RemoveAt(0);
        return labels;
    }

    /// <summary>
    /// For each of the last twelve months, the Mondays that fall in it. A week
    /// belongs to the month its Monday is in, so every week appears exactly once
    /// and a month holds four or five of them — the grid's five rows.
    /// </summary>
    private static DateOnly[][] WeeklyColumnMondays(DateOnly today)
    {
        var thisMonth = new DateOnly(today.Year, today.Month, 1);
        return Enumerable.Range(0, WeeklyMonths)
            .Select(i => thisMonth.AddMonths(i - (WeeklyMonths - 1)))
            .Select(m =>
            {
                var firstMonday = m.AddDays((8 - (int)m.DayOfWeek) % 7);
                return Enumerable.Range(0, 5).Select(w => firstMonday.AddDays(7 * w))
                    .Where(d => d.Month == m.Month).ToArray();
            })
            .ToArray();
    }

    private static IEnumerable<Slot> WeeklySlots(DateOnly today)
    {
        var months = WeeklyColumnMondays(today);
        for (var c = 0; c < months.Length; c++)
            for (var r = 0; r < months[c].Length; r++)
            {
                var monday = months[c][r];
                if (monday > today) yield break;
                var sunday = monday.AddDays(6);
                yield return new Slot(r, c, monday, sunday < today ? sunday : today);
            }
    }

    private static IReadOnlyList<AxisLabel> WeeklyColumnLabels(DateOnly today)
    {
        var thisMonth = new DateOnly(today.Year, today.Month, 1);
        return Enumerable.Range(0, WeeklyMonths)
            .Select(i => new AxisLabel(i, Mmm(thisMonth.AddMonths(i - (WeeklyMonths - 1)))))
            .ToArray();
    }

    private static string Mmm(DateOnly d) => d.ToString("MMM", CultureInfo.InvariantCulture);
}
