using Tamp.Findings.Application.Projects;
using static Tamp.Findings.Application.Projects.BuildActivity;

namespace Tamp.Findings.Application.Tests.Projects;

// The hub header's build-activity heatmap (TFND-268): which unit a project
// gets, how commits land in cells, and how cells are shaded.
public class BuildActivityTests
{
    private static readonly DateOnly Today = new(2026, 12, 8);   // a Tuesday

    private static DateTimeOffset At(DateOnly d, int hour = 12) =>
        new(d.ToDateTime(new TimeOnly(hour, 0)), TimeSpan.Zero);

    private static IEnumerable<DateTimeOffset> On(params DateOnly[] days) => days.Select(d => At(d));

    // ── Unit choice ─────────────────────────────────────────────────────

    [Fact]
    public void Both_live_projects_cadences_get_weekly_cells()
    {
        // tamp-findings built on 12 of its 72 days, tamp-core on 17 of 70 —
        // the live shapes on 2026-12-08. Neither is a daily builder.
        var first = Today.AddDays(-71);
        var findings = Enumerable.Range(0, 12).Select(i => first.AddDays(i * 6)).ToArray();
        var core = Enumerable.Range(0, 17).Select(i => Today.AddDays(-69 + i * 4)).ToArray();

        Assert.Equal(ActivityUnit.Week, Build(On(findings), At(first), Today).Unit);
        Assert.Equal(ActivityUnit.Week, Build(On(core), At(Today.AddDays(-69)), Today).Unit);
    }

    [Fact]
    public void A_project_building_on_most_days_gets_the_day_grid()
    {
        var first = Today.AddDays(-200);
        var days = Enumerable.Range(0, 90).Where(i => i % 2 == 0).Select(i => Today.AddDays(-i)).ToArray();

        var grid = Build(On(days), At(first), Today);

        Assert.Equal(ActivityUnit.Day, grid.Unit);
        Assert.Equal(0.5, grid.Cadence, 2);
    }

    [Fact]
    public void A_new_project_building_every_day_is_still_weekly_until_it_has_a_month_of_history()
    {
        // Every day for 10 days is 100% cadence, but two weeks is a burst, not a
        // cadence — and a 26-week day grid would be almost entirely empty.
        var days = Enumerable.Range(0, 10).Select(i => Today.AddDays(-i)).ToArray();

        var grid = Build(On(days), At(days[^1]), Today);

        Assert.Equal(ActivityUnit.Week, grid.Unit);
        Assert.Equal(1.0, grid.Cadence, 2);
    }

    [Fact]
    public void Cadence_is_measured_over_the_days_the_project_has_existed_not_a_fixed_ninety()
    {
        // 15 active days of the last 30 is 50%, not 15/90.
        var first = Today.AddDays(-29);
        var days = Enumerable.Range(0, 30).Where(i => i % 2 == 0).Select(i => Today.AddDays(-i)).ToArray();

        Assert.Equal(0.5, Cadence(days, first, Today), 2);
        Assert.Equal(0, Cadence([], null, Today));
    }

    // ── Layout ──────────────────────────────────────────────────────────

    [Fact]
    public void The_weekly_grid_is_twelve_months_of_mondays_each_week_once_ending_today()
    {
        var grid = Build([], At(Today.AddYears(-3)), Today);

        Assert.Equal(ActivityUnit.Week, grid.Unit);
        Assert.Equal(12, grid.Columns);
        Assert.Equal(5, grid.Rows);
        Assert.Equal(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
            grid.ColumnLabels.Select(l => l.Text));
        Assert.Empty(grid.RowLabels);

        // Consecutive Mondays with no gap and no repeat: every week is in exactly one cell.
        var ordered = grid.Cells.OrderBy(c => c.Column).ThenBy(c => c.Row).ToArray();
        Assert.All(ordered, c => Assert.Equal(DayOfWeek.Monday, c.From.DayOfWeek));
        for (var i = 1; i < ordered.Length; i++)
            Assert.Equal(ordered[i - 1].From.AddDays(7), ordered[i].From);
        Assert.All(ordered, c => Assert.Equal(c.From.Month, new DateOnly(2026, 1, 1).AddMonths(c.Column).Month));

        // The current week runs Monday to today, and nothing after today is drawn.
        Assert.Equal(new DateOnly(2026, 12, 7), ordered[^1].From);
        Assert.Equal(Today, ordered[^1].To);
        Assert.Equal(Today, grid.To);
        Assert.DoesNotContain(grid.Cells, c => c.To > Today);
    }

    [Fact]
    public void The_daily_grid_is_twenty_six_weeks_by_weekday_ending_today()
    {
        var days = Enumerable.Range(0, 90).Select(i => Today.AddDays(-i)).ToArray();

        var grid = Build(On(days), At(Today.AddYears(-1)), Today);

        Assert.Equal(ActivityUnit.Day, grid.Unit);
        Assert.Equal((7, 26), (grid.Rows, grid.Columns));
        Assert.Equal(["Mon", "Wed", "Fri"], grid.RowLabels.Select(l => l.Text));
        Assert.All(grid.Cells, c => Assert.Equal(c.From, c.To));
        Assert.All(grid.Cells, c => Assert.Equal(c.Row, ((int)c.From.DayOfWeek + 6) % 7));
        Assert.Equal(25 * 7 + 2, grid.Cells.Count);   // 25 full weeks + Monday and Tuesday of this one
        Assert.Equal(Today, grid.Cells[^1].From);
        Assert.Equal(25, grid.Cells[^1].Column);

        // A month is labelled at the first column that starts in it, never twice.
        Assert.Equal(grid.ColumnLabels.Count, grid.ColumnLabels.Select(l => l.Text).Distinct().Count());
        Assert.Contains(grid.ColumnLabels, l => l.Text == "Dec");
    }

    [Fact]
    public void The_fetch_window_covers_both_layouts_and_the_cadence_window()
    {
        var from = FetchFrom(Today);
        var weekly = Build([], At(Today.AddYears(-3)), Today);
        var daily = Build(On(Enumerable.Range(0, 90).Select(i => Today.AddDays(-i)).ToArray()), At(Today.AddYears(-3)), Today);

        Assert.Equal(from, weekly.From);
        Assert.True(from <= daily.From);
        Assert.True(from <= Today.AddDays(-(CadenceDays - 1)));
    }

    // ── Counting ────────────────────────────────────────────────────────

    [Fact]
    public void A_cell_counts_each_commit_in_its_period_and_ignores_anything_outside_the_grid()
    {
        var monday = new DateOnly(2026, 11, 2);
        var times = new[]
        {
            At(monday, 1), At(monday, 23), At(monday.AddDays(6), 12),   // three in the week of 2 Nov
            At(monday.AddDays(7)),                                      // one the week after
            At(Today.AddYears(-2)),                                     // outside the twelve months
            At(Today.AddDays(1)),                                       // tomorrow: not drawn
        };

        var grid = Build(times, At(Today.AddYears(-3)), Today);

        Assert.Equal(3, grid.Cells.Single(c => c.From == monday).Count);
        Assert.Equal(1, grid.Cells.Single(c => c.From == monday.AddDays(7)).Count);
        Assert.Equal(4, grid.Total);
        Assert.Equal(2, grid.ActiveCells);
    }

    [Fact]
    public void Weeks_before_the_first_build_are_no_data_not_inactivity()
    {
        // tamp-findings' first ingest was 27 Sep 2026: the nine months before it
        // were not quiet, they were unmeasured.
        var first = new DateOnly(2026, 9, 27);   // a Sunday: the week of 21 Sep contains it
        var grid = Build(On(first, new DateOnly(2026, 10, 1)), At(first), Today);

        Assert.All(grid.Cells.Where(c => c.To < first), c =>
        {
            Assert.Equal(CellState.BeforeFirstBuild, c.State);
            Assert.Equal(0, c.Level);
        });
        var firstWeek = grid.Cells.Single(c => c.From == new DateOnly(2026, 9, 21));
        Assert.Equal(CellState.Counted, firstWeek.State);
        Assert.Equal(1, firstWeek.Count);
        Assert.Equal(first, grid.FirstBuild);
    }

    [Fact]
    public void A_project_with_no_builds_still_gets_a_full_labelled_grid()
    {
        var grid = Build([], null, Today);

        Assert.NotEmpty(grid.Cells);
        Assert.Equal(12, grid.ColumnLabels.Count);
        Assert.All(grid.Cells, c => Assert.Equal(CellState.BeforeFirstBuild, c.State));
        Assert.Equal(0, grid.Total);
        Assert.Null(grid.FirstBuild);
        Assert.Equal(["0", null, null, null, null], grid.Legend.Select(s => s.Range));
    }

    // ── Shading ─────────────────────────────────────────────────────────

    [Fact]
    public void Shading_is_quartiles_of_this_projects_own_non_zero_cells()
    {
        Assert.Equal([1, 1, 1], Thresholds([1, 1, 1, 1, 5]));
        Assert.Equal([2, 4, 6], Thresholds([1, 2, 3, 4, 5, 6, 7, 8]));
        Assert.Empty(Thresholds([0, 0]));

        int[] t = [2, 4, 6];
        Assert.Equal([0, 1, 1, 2, 2, 3, 3, 4, 4], new[] { 0, 1, 2, 3, 4, 5, 6, 7, 80 }.Select(n => LevelOf(n, t)));
    }

    [Fact]
    public void A_quiet_project_and_a_busy_one_both_reach_the_darkest_shade_at_their_own_peak()
    {
        // tamp-findings' busiest week is 80 commits, tamp-core's 13. A fixed
        // scale would leave one of them pale or the other saturated.
        DateOnly Week(int ago) => new DateOnly(2026, 12, 7).AddDays(-7 * ago);
        var busy = new[] { (Week(10), 80), (Week(8), 17), (Week(6), 3), (Week(3), 1), (Week(1), 3) };
        var quiet = new[] { (Week(10), 13), (Week(8), 1), (Week(6), 4), (Week(3), 5), (Week(1), 2) };

        foreach (var weeks in new[] { busy, quiet })
        {
            var times = weeks.SelectMany(w => Enumerable.Repeat(At(w.Item1), w.Item2));
            var grid = Build(times, At(Week(10)), Today);
            var peak = weeks.MaxBy(w => w.Item2).Item1;

            Assert.Equal(4, grid.Cells.Single(c => c.From == peak).Level);
            Assert.Equal(1, grid.Cells.Where(c => c.Count > 0).Min(c => c.Level));
        }
    }

    [Fact]
    public void The_legend_names_the_counts_each_shade_covers()
    {
        DateOnly Week(int ago) => new DateOnly(2026, 12, 7).AddDays(-7 * ago);
        var counts = new[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        var times = counts.SelectMany((n, i) => Enumerable.Repeat(At(Week(i)), n));

        var grid = Build(times, At(Week(20)), Today);

        Assert.Equal(["0", "1–2", "3–4", "5–6", "7–8"], grid.Legend.Select(s => s.Range));
    }
}
