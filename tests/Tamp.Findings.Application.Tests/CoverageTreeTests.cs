using Tamp.Findings.Application.Risk;

namespace Tamp.Findings.Application.Tests;

// TFND-279: the coverage page's namespace tree. Shapes are taken from the lab's real data —
// tamp-findings (one Tamp.Findings root plus top-level Program classes) and tamp-core (a root
// namespace "Tamp" with types of its own and many assemblies beneath it).
public class CoverageTreeTests
{
    private static CoverageFileRow F(string path, int covered, int total, int cb = 0, int tb = 0) =>
        new(path, 0, covered, total, 0, cb, tb);

    private static CoverageNamespaceRow Ns(string name, params CoverageFileRow[] files) =>
        new(name, 0, files.Sum(f => f.CoveredSeq), files.Sum(f => f.TotalSeq), 0,
            files.Sum(f => f.CoveredBranch), files.Sum(f => f.TotalBranch), files);

    private static CoverageModuleRow M(string name, params CoverageNamespaceRow[] nss) =>
        new(name, 0, nss.Sum(n => n.CoveredSeq), nss.Sum(n => n.TotalSeq), 0,
            nss.Sum(n => n.CoveredBranch), nss.Sum(n => n.TotalBranch), nss);

    private static IReadOnlyList<CoverageModuleRow> FindingsShape() =>
    [
        M("Tamp.Findings.Api",
            Ns("Tamp.Findings.Api.Endpoints", F("src/Api/Endpoints/A.cs", 90, 100, 9, 10), F("src/Api/Endpoints/B.cs", 10, 100, 1, 10)),
            Ns(CoverageTree.GlobalNamespace, F("src/Api/Program.cs", 0, 20))),
        M("Tamp.Findings.Web",
            Ns("Tamp.Findings.Web.Components.Compliance", F("src/Web/Components/Compliance/X.razor", 5, 50)),
            Ns("Tamp.Findings.Web.Components.Pages", F("src/Web/Components/Pages/P.razor", 40, 50)),
            Ns("Tamp.Findings.Web.Routing", F("src/Web/Routing/Routes.cs", 30, 30))),
        M("tamp-findings-gate",
            Ns(CoverageTree.GlobalNamespace, F("src/Gate/Program.cs", 5, 10))),
    ];

    private static IReadOnlySet<string> None => new HashSet<string>();

    [Fact]
    public void The_lone_common_root_is_hoisted_so_the_first_level_is_the_real_namespaces()
    {
        var roots = CoverageTree.Build(FindingsShape());

        // Not one "Tamp.Findings" row: Api, Web and the global bucket, chains folded into full names.
        Assert.Equal(["(global)", "Tamp.Findings.Api.Endpoints", "Tamp.Findings.Web"], roots.Select(r => r.Label).Order(StringComparer.Ordinal));
        Assert.All(roots, r => Assert.Equal(CoverageTreeNodeKind.Namespace, r.Kind));
    }

    [Fact]
    public void Single_child_chains_fold_into_one_row()
    {
        var web = CoverageTree.Build(FindingsShape()).Single(r => r.Id == "Tamp.Findings.Web");

        // Web → Components has two children so it stays; Api → Endpoints is a one-child chain.
        Assert.Equal(["Components", "Routing"], web.Children.Select(c => c.Label).Order(StringComparer.Ordinal));
        var api = CoverageTree.Build(FindingsShape()).Single(r => r.Id == "Tamp.Findings.Api.Endpoints");
        Assert.Equal(api.Id, api.Label);
        Assert.All(api.Children, c => Assert.Equal(CoverageTreeNodeKind.File, c.Kind));
    }

    [Fact]
    public void Rollups_are_sums_of_the_classes_beneath_not_averages_of_percentages()
    {
        var roots = CoverageTree.Build(FindingsShape());
        var web = roots.Single(r => r.Id == "Tamp.Findings.Web");

        // 5+40+30 of 50+50+30. The average of the child percentages (10, 80, 100) would be 63.3.
        Assert.Equal((75, 130), (web.CoveredSeq, web.TotalSeq));
        Assert.Equal(100.0 * 75 / 130, web.SeqPercent!.Value, 6);

        var api = roots.Single(r => r.Id == "Tamp.Findings.Api.Endpoints");
        Assert.Equal((100, 200, 10, 20), (api.CoveredSeq, api.TotalSeq, api.CoveredBranch, api.TotalBranch));

        // The top level accounts for every line in the report.
        Assert.Equal(FindingsShape().Sum(m => m.TotalSeq), roots.Sum(r => r.TotalSeq));
        Assert.Equal(FindingsShape().Sum(m => m.CoveredSeq), roots.Sum(r => r.CoveredSeq));
    }

    [Fact]
    public void Each_level_is_lowest_coverage_first_and_empty_rows_go_last()
    {
        var roots = CoverageTree.Build([
            M("A", Ns("A.Good", F("g.cs", 9, 10)), Ns("A.Bad", F("b.cs", 1, 10)), Ns("A.Empty", F("e.cs", 0, 0))),
            M("Z", Ns("Z", F("z.cs", 4, 10))),
        ]);

        Assert.Equal(["Z", "A"], roots.Select(r => r.Id));   // 40% before 50% (10/20 — the empty file adds nothing)
        var a = roots.Single(r => r.Id == "A");
        Assert.Equal(["Bad", "Good", "Empty"], a.Children.Select(c => c.Label));
        Assert.Null(a.Children[2].SeqPercent);   // nothing executable reads "—", not 0%
    }

    [Fact]
    public void A_root_with_types_of_its_own_keeps_them_as_a_row_beside_its_children()
    {
        // tamp-core: Tamp.Core puts types directly in "Tamp", and every other assembly is under it.
        var roots = CoverageTree.Build([
            M("Tamp.Core", Ns("Tamp", F("src/Core/Target.cs", 50, 100)), Ns("Tamp.Diagnostics", F("src/Core/Diag.cs", 1, 2))),
            M("Tamp.Cli", Ns("Tamp.Cli", F("src/Cli/Program.cs", 3, 4))),
        ]);

        Assert.Equal(["Tamp", "Tamp.Cli", "Tamp.Diagnostics"], roots.Select(r => r.Label).Order(StringComparer.Ordinal));
        var own = roots.Single(r => r.Id == "Tamp");
        Assert.Equal(["Target.cs"], own.Children.Select(c => c.Label));
        Assert.Equal(106, roots.Sum(r => r.TotalSeq));
    }

    [Fact]
    public void Assemblies_tag_the_rows_where_the_contributing_set_changes()
    {
        var roots = CoverageTree.Build([
            M("Tamp.Cli", Ns("Tamp.Cli.Mcp", F("a.cs", 1, 2)), Ns("Tamp.Cli.Scaffold.Templates", F("t1.cs", 1, 2))),
            M("Tamp.Migrate", Ns("Tamp.Cli.Scaffold.Templates", F("t2.cs", 1, 2)), Ns("Tamp.Migrate", F("m.cs", 1, 2))),
        ]);

        var cli = roots.Single(r => r.Id == "Tamp.Cli");
        Assert.True(cli.ShowAssemblies);
        Assert.Equal(["Tamp.Cli", "Tamp.Migrate"], cli.Assemblies);
        var mcp = cli.Children.Single(c => c.Label == "Mcp");
        Assert.True(mcp.ShowAssemblies);   // narrows to one assembly
        Assert.Equal(["Tamp.Cli"], mcp.Assemblies);
        var templates = cli.Children.Single(c => c.Label == "Scaffold.Templates");
        Assert.False(templates.ShowAssemblies);   // same pair as its parent: no repeat
    }

    [Fact]
    public void A_file_in_two_assemblies_under_one_namespace_is_one_leaf_with_summed_counts()
    {
        var roots = CoverageTree.Build([
            M("A", Ns("Shared.Ns", F("src/Shared/Linked.cs", 1, 10)), Ns("Other", F("o.cs", 1, 1))),
            M("B", Ns("Shared.Ns", F("src/Shared/Linked.cs", 4, 10))),
        ]);

        var leaf = Assert.Single(roots.Single(r => r.Id == "Shared.Ns").Children);
        Assert.Equal((5, 20), (leaf.CoveredSeq, leaf.TotalSeq));
        Assert.Equal("src/Shared/Linked.cs", leaf.Path);
    }

    [Fact]
    public void Module_only_legacy_reports_stay_visible_as_childless_assembly_rows()
    {
        var roots = CoverageTree.Build([
            new CoverageModuleRow("Old.Assembly", 50, 5, 10, 0, 0, 0, []),
            M("New", Ns("New", F("n.cs", 1, 1))),
        ]);

        var old = roots.Single(r => r.Kind == CoverageTreeNodeKind.Assembly);
        Assert.False(old.Expandable);
        Assert.Equal(11, roots.Sum(r => r.TotalSeq));
    }

    [Fact]
    public void First_render_shows_the_top_level_only_and_children_appear_only_when_open()
    {
        var roots = CoverageTree.Build(FindingsShape());

        var rows = CoverageTree.Visible(roots, None);
        Assert.Equal(3, rows.Count);
        Assert.All(rows, r => Assert.Equal(0, r.Depth));

        var open = CoverageTree.Toggle(roots, None, "Tamp.Findings.Web");
        rows = CoverageTree.Visible(roots, open);
        Assert.Equal(5, rows.Count);
        Assert.Equal(2, rows.Count(r => r.Depth == 1));
    }

    [Fact]
    public void Closing_a_node_forgets_what_was_open_beneath_it()
    {
        var roots = CoverageTree.Build(FindingsShape());
        var open = CoverageTree.Toggle(roots, None, "Tamp.Findings.Web");
        open = CoverageTree.Toggle(roots, open, "Tamp.Findings.Web.Components");

        open = CoverageTree.Toggle(roots, open, "Tamp.Findings.Web");

        Assert.Empty(open);
    }

    [Fact]
    public void Files_and_unknown_ids_cannot_be_opened()
    {
        var roots = CoverageTree.Build(FindingsShape());
        var file = roots.Single(r => r.Id == "Tamp.Findings.Web").Children.Single(c => c.Label == "Routing").Children[0];

        Assert.Empty(CoverageTree.Toggle(roots, None, file.Id));
        Assert.Empty(CoverageTree.Toggle(roots, None, "No.Such.Namespace"));
    }

    [Fact]
    public void Expand_one_level_walks_the_whole_frontier_down_and_collapse_one_level_walks_it_back()
    {
        var roots = CoverageTree.Build(FindingsShape());

        var one = CoverageTree.ExpandOneLevel(roots, None);
        Assert.Equal(["(global)", "Tamp.Findings.Api.Endpoints", "Tamp.Findings.Web"], one.Order(StringComparer.Ordinal));

        var two = CoverageTree.ExpandOneLevel(roots, one);
        Assert.Contains("Tamp.Findings.Web.Components", two);
        Assert.Contains("Tamp.Findings.Web.Routing", two);

        var three = CoverageTree.ExpandOneLevel(roots, two);
        Assert.False(CoverageTree.CanExpand(roots, three));
        Assert.Equal(three.Order(StringComparer.Ordinal), CoverageTree.ExpandOneLevel(roots, three).Order(StringComparer.Ordinal));   // nothing left: a no-op

        Assert.Equal(two.Order(StringComparer.Ordinal), CoverageTree.CollapseOneLevel(roots, three).Order(StringComparer.Ordinal));
        Assert.Equal(one.Order(StringComparer.Ordinal), CoverageTree.CollapseOneLevel(roots, two).Order(StringComparer.Ordinal));
        Assert.Empty(CoverageTree.CollapseOneLevel(roots, one));
    }

    [Fact]
    public void Collapse_one_level_closes_the_deepest_open_level_across_the_tree()
    {
        var roots = CoverageTree.Build(FindingsShape());
        var open = CoverageTree.Toggle(roots, None, "Tamp.Findings.Web");
        open = CoverageTree.Toggle(roots, open, "Tamp.Findings.Web.Components");
        open = CoverageTree.Toggle(roots, open, "Tamp.Findings.Api.Endpoints");

        var after = CoverageTree.CollapseOneLevel(roots, open);

        // Components is the only open node at depth 1; the depth-0 rows stay open until the next press.
        Assert.Equal(["Tamp.Findings.Api.Endpoints", "Tamp.Findings.Web"], after.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Stale_open_ids_from_an_old_link_are_dropped_by_the_level_buttons()
    {
        var roots = CoverageTree.Build(FindingsShape());
        var stale = new HashSet<string> { "Gone.Namespace", "Tamp.Findings.Web.Components" };   // child of a closed parent

        Assert.Equal(3, CoverageTree.Visible(roots, stale).Count);
        Assert.Equal(["(global)", "Tamp.Findings.Api.Endpoints", "Tamp.Findings.Web"],
            CoverageTree.ExpandOneLevel(roots, stale).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void The_open_set_round_trips_through_its_url_form()
    {
        var open = new HashSet<string> { "Tamp.Findings.Web.Components", "(global)", "Tamp.Findings.Web" };

        var text = CoverageTree.FormatOpen(open);

        Assert.Equal("%28global%29,Tamp.Findings.Web,Tamp.Findings.Web.Components", text);
        Assert.Equal(open.Order(StringComparer.Ordinal), CoverageTree.ParseOpen(text).Order(StringComparer.Ordinal));
        Assert.Empty(CoverageTree.ParseOpen(null));
        Assert.Empty(CoverageTree.ParseOpen(""));
        Assert.Equal(["A.B", "C"], CoverageTree.ParseOpen("A.B%2CC").Order(StringComparer.Ordinal));   // an encoded comma still splits
    }
}
