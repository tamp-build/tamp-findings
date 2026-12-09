using Tamp.Findings.Application.Projects;
using Tamp.Findings.Web.Services;

namespace Tamp.Findings.Api.Tests;

// The Portfolio table's order (TFND-302). The page answers "which project is worst
// right now", so it opens on score, worst first. The rendered page, header caret
// included, is covered by PageBPortfolioSortTests in the integration suite, which
// has a database to load rows from; this covers the order itself over every case.
public class PortfolioSortTests
{
    private static PortfolioRow Row(string project, double? score, string client = "acme") =>
        new(Guid.NewGuid(), project, client, score, Band: null, Gates: null, LastBuild: null, Blocking: [], Trend: null);

    private static string[] Names(IEnumerable<PortfolioRow> rows) => rows.Select(r => r.ProjectName).ToArray();

    [Fact]
    public void The_default_is_score_worst_first()
    {
        Assert.Equal(PortfolioColumn.Score, PortfolioSort.DefaultColumn);
        Assert.False(PortfolioSort.DefaultAscending);

        var rows = new[] { Row("mid", 40), Row("best", 5), Row("worst", 90) };

        var ordered = PortfolioSort.Order(rows, PortfolioSort.DefaultColumn, PortfolioSort.DefaultAscending);

        Assert.Equal(["worst", "mid", "best"], Names(ordered));
    }

    [Fact]
    public void Equal_scores_are_broken_by_project_name_ascending()
    {
        var rows = new[] { Row("charlie", 50), Row("Alpha", 50), Row("bravo", 50), Row("top", 80) };

        var ordered = PortfolioSort.Order(rows, PortfolioColumn.Score, ascending: false);

        // Case-insensitive, and ascending even though the score runs descending.
        Assert.Equal(["top", "Alpha", "bravo", "charlie"], Names(ordered));
    }

    [Fact]
    public void Unscored_projects_sort_after_every_scored_one_by_default()
    {
        var rows = new[] { Row("never-b", null), Row("zero", 0), Row("never-a", null), Row("high", 70) };

        var ordered = PortfolioSort.Order(rows, PortfolioSort.DefaultColumn, PortfolioSort.DefaultAscending);

        Assert.Equal(["high", "zero", "never-a", "never-b"], Names(ordered));
    }

    [Fact]
    public void Unscored_projects_still_sort_last_when_score_runs_ascending()
    {
        // An unscored project is neither the best nor the worst. Ascending must not
        // lift it above the genuinely best project, which a NegativeInfinity key did.
        var rows = new[] { Row("never", null), Row("high", 70), Row("zero", 0) };

        var ordered = PortfolioSort.Order(rows, PortfolioColumn.Score, ascending: true);

        Assert.Equal(["zero", "high", "never"], Names(ordered));
    }

    [Fact]
    public void Clicking_score_from_another_column_starts_worst_first()
    {
        var (column, ascending) = PortfolioSort.Click(PortfolioColumn.Client, ascending: true, PortfolioColumn.Score);

        Assert.Equal(PortfolioColumn.Score, column);
        Assert.False(ascending);
    }

    [Theory]
    [InlineData(PortfolioColumn.Project)]
    [InlineData(PortfolioColumn.Client)]
    [InlineData(PortfolioColumn.Band)]
    [InlineData(PortfolioColumn.Ship)]
    [InlineData(PortfolioColumn.LastBuild)]
    public void Clicking_any_other_column_starts_ascending(PortfolioColumn clicked)
    {
        var (column, ascending) = PortfolioSort.Click(PortfolioColumn.Score, ascending: false, clicked);

        Assert.Equal(clicked, column);
        Assert.True(ascending);
    }

    [Theory]
    [InlineData(PortfolioColumn.Score, false)]
    [InlineData(PortfolioColumn.Score, true)]
    [InlineData(PortfolioColumn.Client, true)]
    [InlineData(PortfolioColumn.Client, false)]
    public void Clicking_the_active_column_toggles_its_direction(PortfolioColumn active, bool ascending)
    {
        var (column, nowAscending) = PortfolioSort.Click(active, ascending, active);

        Assert.Equal(active, column);
        Assert.Equal(!ascending, nowAscending);
    }

    [Fact]
    public void Other_columns_order_as_before()
    {
        var rows = new[] { Row("b", 10, client: "Zed"), Row("a", 20, client: "acme"), Row("c", 30, client: "acme") };

        Assert.Equal(["a", "c", "b"], Names(PortfolioSort.Order(rows, PortfolioColumn.Client, ascending: true)));
        Assert.Equal(["b", "a", "c"], Names(PortfolioSort.Order(rows, PortfolioColumn.Client, ascending: false)));
        Assert.Equal(["a", "b", "c"], Names(PortfolioSort.Order(rows, PortfolioColumn.Project, ascending: true)));
    }
}
