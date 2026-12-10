using Tamp.Findings.Application.Projects;

namespace Tamp.Findings.Web.Services;

/// <summary>The Portfolio table's sortable columns.</summary>
public enum PortfolioColumn { Project, Client, Score, Band, Ship, LastBuild }

/// <summary>
/// How the Portfolio table orders its rows, as a function rather than page code
/// (TFND-302), so the order can be tested without rendering the page.
///
/// The page answers "which project is worst right now", so it opens on score,
/// worst (highest) first. It used to open on Client ascending, which put the
/// answer wherever the alphabet happened to put it.
/// </summary>
public static class PortfolioSort
{
    /// <summary>The column the page opens on: score.</summary>
    public const PortfolioColumn DefaultColumn = PortfolioColumn.Score;

    /// <summary>The direction it opens in: descending, worst first.</summary>
    public const bool DefaultAscending = false;

    /// <summary>
    /// The direction a column starts in when it is clicked while another column is
    /// the active one. Score starts worst first, matching the default; every other
    /// column starts ascending.
    /// </summary>
    public static bool StartsAscending(PortfolioColumn column) => column != PortfolioColumn.Score;

    /// <summary>
    /// A header click: the active column toggles direction, any other column becomes
    /// active in its starting direction.
    /// </summary>
    public static (PortfolioColumn Column, bool Ascending) Click(
        PortfolioColumn current, bool ascending, PortfolioColumn clicked) =>
        current == clicked ? (current, !ascending) : (clicked, StartsAscending(clicked));

    /// <summary>
    /// The rows in table order. Ties are broken by project name ascending in either
    /// direction, so the order is stable.
    ///
    /// An unscored project (never ingested a build) sorts after every scored one in
    /// BOTH directions when sorting by score. It is neither the best nor the worst:
    /// it has no score to compare. Mapping it to negative infinity put it last when
    /// descending but first when ascending, above the genuinely best project.
    /// </summary>
    public static IReadOnlyList<PortfolioRow> Order(
        IEnumerable<PortfolioRow> rows, PortfolioColumn column, bool ascending)
    {
        IOrderedEnumerable<PortfolioRow> ordered = column switch
        {
            PortfolioColumn.Project   => By(rows, r => r.ProjectName, ascending, StringComparer.OrdinalIgnoreCase),
            PortfolioColumn.Client    => By(rows, r => r.ClientName, ascending, StringComparer.OrdinalIgnoreCase),
            PortfolioColumn.Score     => ByScore(rows, ascending),
            PortfolioColumn.Band      => By(rows, r => BandRank(r.Band), ascending),
            PortfolioColumn.Ship      => By(rows, r => ShipRank(r.Ship), ascending),
            PortfolioColumn.LastBuild => By(rows, r => r.LastBuild ?? DateTimeOffset.MinValue, ascending),
            _                         => By(rows, r => r.ClientName, ascending, StringComparer.OrdinalIgnoreCase),
        };
        // Deterministic tie-break: project name, always ascending.
        return ordered.ThenBy(r => r.ProjectName, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static IOrderedEnumerable<PortfolioRow> ByScore(IEnumerable<PortfolioRow> rows, bool ascending)
    {
        // Scored first, whichever way the scores themselves run.
        var scoredFirst = rows.OrderBy(r => r.Score is null);
        return ascending
            ? scoredFirst.ThenBy(r => r.Score)
            : scoredFirst.ThenByDescending(r => r.Score);
    }

    private static IOrderedEnumerable<PortfolioRow> By<TKey>(
        IEnumerable<PortfolioRow> rows, Func<PortfolioRow, TKey> key, bool ascending, IComparer<TKey>? cmp = null) =>
        ascending ? rows.OrderBy(key, cmp) : rows.OrderByDescending(key, cmp);

    private static int BandRank(string? band) => band switch
    {
        "green" => 0, "yellow" => 1, "orange" => 2, "red" => 3, _ => 4,
    };

    // Worst-first ranking: a project nobody has scanned outranks a merely bad one.
    private static int ShipRank(ShipState s) => s switch
    {
        ShipState.Clear => 0, ShipState.Blocked => 1, ShipState.NoScan => 2, _ => 3,
    };
}
