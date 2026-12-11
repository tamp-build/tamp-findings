using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Application.Risk;

namespace Tamp.Findings.Application.Tests;

/// <summary>
/// TFND-320: the one walk that says which packages are direct and which direct dependencies pull
/// each transitive one in. The graph shapes here are the ones that break a naive walk: a diamond
/// (reached twice, listed once), a multi-level chain (attributed to the top, not the parent), a
/// cycle, a self-loop, and the both-direct-and-transitive case only an SBOM root can express.
/// </summary>
public class DependencyRolesTests
{
    private static readonly Guid Snap = Guid.NewGuid();

    private static DependencyNode N(string name, bool? recordedDirect = null, bool dev = false, Guid? snap = null) =>
        new(Guid.NewGuid(), snap ?? Snap, $"pkg:nuget/{name}@1.0.0", name, "1.0.0", dev, recordedDirect);

    private static DependencyEdge E(DependencyNode parent, DependencyNode child) => new(parent.Id, child.Id);

    private static string[] Via(DependencyRoles roles, DependencyNode n) =>
        roles.For(n.Id)!.PulledInBy.Select(p => p.Name).ToArray();

    [Fact]
    public void Without_a_root_a_package_nothing_depends_on_is_direct_and_a_chain_is_attributed_to_its_top()
    {
        var sdk = N("Sdk", dev: true);
        var host = N("Host", dev: true);
        var json = N("Json", dev: true);
        var xunit = N("xunit");
        var core = N("xunit.core");
        var ext = N("xunit.ext");
        var exec = N("xunit.exec");
        var roles = DependencyRoles.Compute(
            [sdk, host, json, xunit, core, ext, exec],
            [E(sdk, host), E(host, json), E(xunit, core), E(core, ext), E(core, exec), E(exec, ext)]);

        Assert.Equal(DependencyRoles.SourceNoIncomingEdge, roles.Source);
        Assert.True(roles.For(sdk.Id)!.Direct);
        Assert.True(roles.For(xunit.Id)!.Direct);
        Assert.False(roles.For(json.Id)!.Direct);
        // Two levels down, still the direct dependency — not the parent.
        Assert.Equal(["Sdk"], Via(roles, json));
        // Reached by two paths, named once.
        Assert.Equal(["xunit"], Via(roles, ext));
        Assert.Empty(Via(roles, sdk));
        Assert.True(roles.For(json.Id)!.DevDependency);
    }

    [Fact]
    public void A_recorded_root_wins_and_can_say_direct_and_transitive_at_once()
    {
        var analysis = N("CodeAnalysis", recordedDirect: true);
        var memory = N("System.Memory", recordedDirect: true);
        var humanizer = N("Humanizer", recordedDirect: false);
        var orphan = N("Orphan", recordedDirect: false);
        var roles = DependencyRoles.Compute(
            [analysis, memory, humanizer, orphan],
            [E(analysis, memory), E(analysis, humanizer)]);

        Assert.Equal(DependencyRoles.SourceSbomRoot, roles.Source);
        Assert.True(roles.For(memory.Id)!.Direct);
        Assert.Equal(["CodeAnalysis"], Via(roles, memory));
        // Nothing depends on it, but the root does not list it: not direct.
        Assert.False(roles.For(orphan.Id)!.Direct);
        Assert.Empty(Via(roles, orphan));
        // The closure anchors: a both-ways package anchors itself and its puller; an orphan only itself.
        Assert.Equal(new[] { analysis.Id, memory.Id }.Order(), roles.Anchors(memory.Id).Order());
        Assert.Equal([orphan.Id], roles.Anchors(orphan.Id));
        Assert.Equal([analysis.Id], roles.Anchors(humanizer.Id));
    }

    [Fact]
    public void A_flat_sbom_says_nothing_rather_than_calling_everything_direct()
    {
        var a = N("A");
        var b = N("B");
        var roles = DependencyRoles.Compute([a, b], []);

        Assert.Equal(DependencyRoles.SourceNone, roles.Source);
        Assert.Null(roles.For(a.Id)!.Direct);
        Assert.Empty(Via(roles, b));
        Assert.Equal([a.Id], roles.Anchors(a.Id));
    }

    [Fact]
    public void Cycles_self_loops_and_dangling_edges_do_not_hang_or_invent_parents()
    {
        var top = N("Top");
        var x = N("X");
        var y = N("Y");
        var roles = DependencyRoles.Compute(
            [top, x, y],
            [E(top, x), E(x, y), E(y, x), new DependencyEdge(top.Id, top.Id), new DependencyEdge(Guid.NewGuid(), top.Id)]);

        Assert.True(roles.For(top.Id)!.Direct);
        Assert.Equal(["Top"], Via(roles, x));
        Assert.Equal(["Top"], Via(roles, y));
        Assert.Empty(Via(roles, top));
        Assert.Null(roles.For(Guid.NewGuid()));
        Assert.Single(roles.Anchors(Guid.Empty));
    }

    [Fact]
    public void Snapshots_are_placed_separately_and_a_mixed_build_says_so()
    {
        var other = Guid.NewGuid();
        var rooted = N("Rooted", recordedDirect: true);
        var a = N("A", snap: other);
        var b = N("B", snap: other);
        var roles = DependencyRoles.Compute([rooted, a, b], [E(a, b)]);

        Assert.Equal(DependencyRoles.SourceSbomRoot, roles.Sources[Snap]);
        Assert.Equal(DependencyRoles.SourceNoIncomingEdge, roles.Sources[other]);
        Assert.Equal("mixed", roles.Source);
        Assert.Null(DependencyRoles.Empty.Source);
        Assert.Equal(3, roles.All.Count);
    }

    [Theory]
    [InlineData("node", "pkg:npm/%40types/node@22.10.2", "@types/node")]
    [InlineData("checkout", "pkg:github/actions/checkout@v4", "actions/checkout")]
    [InlineData("commons-lang3", "pkg:maven/org.apache.commons/commons-lang3@3.1?type=jar", "org.apache.commons/commons-lang3")]
    [InlineData("xunit", "pkg:nuget/xunit@2.9.2", "xunit")]
    [InlineData("typescript", "pkg:npm/typescript@5.7.2", "typescript")]
    [InlineData("weird", "not-a-purl", "weird")]
    public void A_package_is_named_the_way_a_person_would_type_it(string name, string purl, string expected) =>
        Assert.Equal(expected, AgentReadService.PackageName(name, purl));
}
