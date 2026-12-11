using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Mcp;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-320: the dependency detail an agent needs to plan upgrades — dev or runtime, direct or
/// transitive and which direct dependency pulls a package in, release dates — on get_dependencies
/// and get_score_category, and the cross-project get_outdated_rollup.
///
/// The fixture is the shape that prompted the ticket, shrunk: two near-identical "games" sharing a
/// test stack (Sdk → Host → Json is a three-level chain, xunit has a diamond), a "server" whose
/// producer recorded the SBOM root (so a package can be direct and transitive at once), a flat
/// SBOM, a project that does not score staleness, one with no build, and another client's project
/// carrying the same packages. The rollup's contract is that it never disagrees with the
/// per-project list, so that is asserted project by project against get_score_category itself.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class ApiBMcpDependencyDetailTests
{
    private readonly DatabaseFixture _fx;
    public ApiBMcpDependencyDetailTests(DatabaseFixture fx) => _fx = fx;

    private sealed record World(
        Guid ClientId, Guid OtherClientId, Guid GameA, Guid GameB, Guid Server, Guid Flat, Guid Disabled,
        Guid NoBuild, Guid Foreign);

    private static RiskPolicyConfig Staleness(bool enabled) => new()
    {
        SchemaVersion = 2,
        Categories = new()
        {
            [RiskCategoryNames.SbomStaleness] = new()
            {
                Enabled = enabled, Max = 10, Weights = new() { ["outdated"] = 0.05, ["stale"] = 0.2 },
            },
        },
    };

    private async Task<World> SeedAsync()
    {
        var s = ApiBSupport.Suffix();
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var now = DateTimeOffset.UtcNow;

        var client = new Client { Name = $"apib-dep-{s}" };
        var other = new Client { Name = $"apib-dep-o-{s}" };
        db.Clients.AddRange(client, other);
        var on = new RiskPolicy { Name = $"stale-on-{s}", Config = Staleness(true) };
        var off = new RiskPolicy { Name = $"stale-off-{s}", Config = Staleness(false) };
        db.RiskPolicies.AddRange(on, off);

        Project P(Client c, string name, RiskPolicy policy) => new() { ClientId = c.Id, Name = $"{name}-{s}", RiskPolicyId = policy.Id };
        var gameA = P(client, "game-a", on);
        var gameB = P(client, "game-b", on);
        var server = P(client, "server", on);
        var flat = P(client, "flat", on);
        var disabled = P(client, "disabled", off);
        var noBuild = P(client, "nobuild", on);
        var foreign = P(other, "foreign", on);
        db.Projects.AddRange(gameA, gameB, server, flat, disabled, noBuild, foreign);

        ComponentVersion Head(Project p, string? pr = null) => new()
        {
            ProjectId = p.Id, VersionString = pr is null ? "1.0.0" : "1.0.0-pr", CommitSha = $"{p.Name}-sha",
            BranchName = pr is null ? "main" : "feature/x", PullRequestRef = pr,
            CreatedAt = pr is null ? now.AddHours(-1) : now,
        };

        // A component, outdated when 'latest' differs. Names unsuffixed: the rollup is scoped to this
        // test's client, and the packages are MEANT to be the same across its projects.
        SbomComponent C(SbomSnapshot snap, string name, string version, string? latest, bool dev = false,
            bool? direct = null, int latestAgeDays = 10, string eco = "nuget", string? purlName = null) => new()
        {
            SbomSnapshotId = snap.Id, Purl = $"pkg:{eco}/{purlName ?? name}@{version}", Name = name, Version = version,
            LatestVersion = latest, DevDependency = dev, Direct = direct, License = "MIT",
            CurrentReleasedAt = now.AddDays(-700), LatestReleasedAt = latest is null ? null : now.AddDays(-latestAgeDays),
        };
        void Edge(SbomSnapshot snap, SbomComponent parent, SbomComponent child) =>
            db.SbomDependencies.Add(new SbomDependency { SbomSnapshotId = snap.Id, ParentComponentId = parent.Id, ChildComponentId = child.Id });

        // ---- The games: no root recorded, so "direct" is "nothing depends on it" ----------------
        SbomSnapshot Game(ComponentVersion cv, bool prExtra = false)
        {
            var snap = new SbomSnapshot { ComponentVersionId = cv.Id, ToolName = "cyclonedx" };
            db.SbomSnapshots.Add(snap);
            var sdk = C(snap, "Microsoft.NET.Test.Sdk", "17.12.0", "18.13.0", dev: true);
            var host = C(snap, "Microsoft.TestPlatform.TestHost", "17.12.0", "18.13.0", dev: true);
            var json = C(snap, "Newtonsoft.Json", "13.0.1", "13.0.4", dev: true, latestAgeDays: 400);
            var cov = C(snap, "Microsoft.CodeCoverage", "17.12.0", "18.13.0", dev: true);
            var xunit = C(snap, "xunit", "2.9.2", "2.9.3", dev: true);
            var core = C(snap, "xunit.core", "2.9.2", "2.9.3", dev: true);
            var ext = C(snap, "xunit.extensibility.core", "2.9.2", "2.9.3", dev: true);
            var exec = C(snap, "xunit.extensibility.execution", "2.9.2", "2.9.3", dev: true);
            var assert = C(snap, "xunit.assert", "2.9.2", "2.9.3", dev: true);
            var app = C(snap, "App.Lib", "1.0.0", null);
            var otherLib = C(snap, "Other.Lib", "1.0.0", "1.0.0");
            var shared = C(snap, "Shared", "1.0.0", "2.0.0");
            var node = C(snap, "node", "22.10.2", "26.6.12", dev: true, eco: "npm", purlName: "%40types/node");
            var undici = C(snap, "undici-types", "6.20.0", "8.14.1", dev: true, eco: "npm");
            var vulnerable = C(snap, "Vulnerable", "1.0.0", "2.0.0");
            db.SbomComponents.AddRange(sdk, host, json, cov, xunit, core, ext, exec, assert, app, otherLib, shared, node, undici, vulnerable);
            db.Vulnerabilities.Add(new Vulnerability { SbomComponentId = vulnerable.Id, AdvisoryId = $"CVE-{s}", Severity = Domain.Values.Severity.High });
            Edge(snap, sdk, host); Edge(snap, host, json); Edge(snap, sdk, cov);
            Edge(snap, xunit, core); Edge(snap, xunit, assert); Edge(snap, core, ext); Edge(snap, core, exec); Edge(snap, exec, ext);
            Edge(snap, app, shared); Edge(snap, otherLib, shared);
            Edge(snap, node, undici);
            if (prExtra) db.SbomComponents.Add(C(snap, "PrOnly", "1.0.0", "9.0.0"));
            return snap;
        }

        var aHead = Head(gameA);
        var bHead = Head(gameB);
        // The same commit, built on a pull-request branch with an extra outdated package. The
        // scorer never judges it; neither list may show it.
        var bPr = Head(gameB, pr: "7");
        var serverHead = Head(server);
        var flatHead = Head(flat);
        var disabledHead = Head(disabled);
        var foreignHead = Head(foreign);
        db.ComponentVersions.AddRange(aHead, bHead, bPr, serverHead, flatHead, disabledHead, foreignHead);
        Game(aHead);
        Game(bHead);
        Game(bPr, prExtra: true);
        Game(foreignHead);

        // ---- The server: its producer recorded the root ------------------------------------------
        var srv = new SbomSnapshot { ComponentVersionId = serverHead.Id, ToolName = "cyclonedx" };
        db.SbomSnapshots.Add(srv);
        var analysis = C(srv, "Microsoft.CodeAnalysis.CSharp", "4.8.0", "5.12.0", direct: true);
        var memory = C(srv, "System.Memory", "4.5.5", "4.6.3", direct: true);
        var humanizer = C(srv, "Humanizer.Core", "2.14.1", "3.0.10", direct: false, latestAgeDays: 300);
        var srvXunit = C(srv, "xunit", "2.9.2", "2.9.3", dev: true, direct: true);
        var orphan = C(srv, "Orphan", "1.0.0", null, direct: false);
        db.SbomComponents.AddRange(analysis, memory, humanizer, srvXunit, orphan);
        Edge(srv, analysis, memory); Edge(srv, analysis, humanizer);

        // ---- Flat: no edges, no root ---------------------------------------------------------------
        var flatSnap = new SbomSnapshot { ComponentVersionId = flatHead.Id, ToolName = "syft" };
        db.SbomSnapshots.Add(flatSnap);
        db.SbomComponents.AddRange(C(flatSnap, "Loose", "1.0.0", "1.1.0"), C(flatSnap, "Fresh", "1.0.0", null));

        // ---- Disabled: outdated, but its policy does not score staleness ---------------------------
        var offSnap = new SbomSnapshot { ComponentVersionId = disabledHead.Id, ToolName = "syft" };
        db.SbomSnapshots.Add(offSnap);
        db.SbomComponents.Add(C(offSnap, "NotScored", "1.0.0", "2.0.0"));

        await db.SaveChangesAsync();
        return new World(client.Id, other.Id, gameA.Id, gameB.Id, server.Id, flat.Id, disabled.Id, noBuild.Id, foreign.Id);
    }

    private static AgentIdentity Agent(ScopeTarget scope) =>
        new(Guid.NewGuid(), "agent", Principal.For(Guid.Empty, "agent:test", false, []), scope);

    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private static JsonElement Json(object o) => JsonSerializer.SerializeToElement(o, Web);

    private static (AgentReadService reads, AgentContext ctx) Services(IServiceScope scope, AgentIdentity identity)
    {
        var ctx = new AgentContext();
        ctx.Attach(identity);
        return (scope.ServiceProvider.GetRequiredService<AgentReadService>(), ctx);
    }

    private static JsonElement ByName(JsonElement array, string name) =>
        array.EnumerateArray().Single(e => e.GetProperty("name").GetString() == name);

    private static string[] Names(JsonElement array) =>
        array.EnumerateArray().Select(e => e.GetProperty("name").GetString()!).ToArray();

    // ---- get_dependencies ----------------------------------------------------------------------

    [SkippableFact]
    public async Task get_dependencies_says_dev_direct_and_which_direct_dependency_pulls_a_package_in()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var answer = Json(await FindingsTools.GetDependenciesAsync(reads, ctx, w.GameA));
        var packages = answer.GetProperty("graph").GetProperty("packages");

        Assert.Equal("noIncomingEdge", answer.GetProperty("directSource").GetString());
        Assert.Equal(15, answer.GetProperty("packages").GetInt32());
        Assert.False(answer.GetProperty("truncated").GetBoolean());

        // Three levels: the thing to upgrade is the top, not the parent.
        var json = ByName(packages, "Newtonsoft.Json");
        Assert.False(json.GetProperty("direct").GetBoolean());
        Assert.True(json.GetProperty("devDependency").GetBoolean());
        Assert.Equal(["Microsoft.NET.Test.Sdk"], Names(json.GetProperty("pulledInBy")));
        Assert.Equal(1, json.GetProperty("pulledInByTotal").GetInt32());
        Assert.NotEqual(JsonValueKind.Null, json.GetProperty("currentReleasedAt").ValueKind);
        Assert.NotEqual(JsonValueKind.Null, json.GetProperty("latestReleasedAt").ValueKind);

        // A diamond is one direct dependency, named once.
        Assert.Equal(["xunit"], Names(ByName(packages, "xunit.extensibility.core").GetProperty("pulledInBy")));
        // Two direct dependencies bring one package in; both are named.
        Assert.Equal(["App.Lib", "Other.Lib"], Names(ByName(packages, "Shared").GetProperty("pulledInBy")));

        var sdk = ByName(packages, "Microsoft.NET.Test.Sdk");
        Assert.True(sdk.GetProperty("direct").GetBoolean());
        Assert.Empty(sdk.GetProperty("pulledInBy").EnumerateArray());
        var app = ByName(packages, "App.Lib");
        Assert.False(app.GetProperty("devDependency").GetBoolean());
        Assert.True(app.GetProperty("direct").GetBoolean());
    }

    [SkippableFact]
    public async Task get_dependencies_pages_packages_and_carries_each_edge_once_across_the_pages()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var seenPackages = new List<string>();
        var seenEdges = 0;
        int total = 0, edgesTotal = 0;
        for (var offset = 0; ; offset += 4)
        {
            var page = Json(await FindingsTools.GetDependenciesAsync(reads, ctx, w.GameA, limit: 4, offset: offset));
            total = page.GetProperty("packages").GetInt32();
            edgesTotal = page.GetProperty("edges").GetInt32();
            var graph = page.GetProperty("graph");
            Assert.True(graph.GetProperty("packages").GetArrayLength() <= 4);
            var onPage = graph.GetProperty("packages").EnumerateArray().Select(p => p.GetProperty("purl").GetString()!).ToHashSet();
            // Edges on a page are the ones INTO its packages.
            Assert.All(graph.GetProperty("edges").EnumerateArray(), e => Assert.Contains(e.GetProperty("childPurl").GetString()!, onPage));
            seenPackages.AddRange(onPage);
            seenEdges += graph.GetProperty("edges").GetArrayLength();
            if (!page.GetProperty("truncated").GetBoolean()) break;
        }

        Assert.Equal(15, total);
        Assert.Equal(11, edgesTotal);
        Assert.Equal(total, seenPackages.Distinct().Count());
        Assert.Equal(edgesTotal, seenEdges);
    }

    [SkippableFact]
    public async Task A_recorded_root_is_used_and_can_make_a_package_direct_and_transitive_at_once()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var answer = Json(await FindingsTools.GetDependenciesAsync(reads, ctx, w.Server));
        var packages = answer.GetProperty("graph").GetProperty("packages");

        Assert.Equal("sbomRoot", answer.GetProperty("directSource").GetString());
        var memory = ByName(packages, "System.Memory");
        Assert.True(memory.GetProperty("direct").GetBoolean());
        Assert.Equal(["Microsoft.CodeAnalysis.CSharp"], Names(memory.GetProperty("pulledInBy")));
        // Nothing depends on it, yet the root does not list it. The fallback would call it direct.
        Assert.False(ByName(packages, "Orphan").GetProperty("direct").GetBoolean());

        var flat = Json(await FindingsTools.GetDependenciesAsync(reads, ctx, w.Flat));
        Assert.Equal("none", flat.GetProperty("directSource").GetString());
        Assert.Equal(JsonValueKind.Null, ByName(flat.GetProperty("graph").GetProperty("packages"), "Loose").GetProperty("direct").ValueKind);
    }

    // ---- get_score_category --------------------------------------------------------------------

    [SkippableFact]
    public async Task sbomStaleness_items_carry_dev_direct_pulledInBy_and_release_dates()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var answer = Json(await FindingsTools.GetScoreCategoryAsync(reads, ctx, w.GameA, "sbomStaleness", limit: 500));
        var items = answer.GetProperty("items");

        Assert.Equal(12, answer.GetProperty("total").GetInt32());
        Assert.Equal("noIncomingEdge", answer.GetProperty("summary").GetProperty("directSource").GetString());
        var host = ByName(items, "Microsoft.TestPlatform.TestHost");
        Assert.True(host.GetProperty("devDependency").GetBoolean());
        Assert.False(host.GetProperty("direct").GetBoolean());
        Assert.Equal(["Microsoft.NET.Test.Sdk"], Names(host.GetProperty("pulledInBy")));
        Assert.True(host.GetProperty("currentReleaseAgeDays").GetInt32() >= 699);
        Assert.NotEqual(JsonValueKind.Null, host.GetProperty("latestReleasedAt").ValueKind);
        var shared = ByName(items, "Shared");
        Assert.False(shared.GetProperty("devDependency").GetBoolean());
        Assert.Contains("counts a devDependency exactly like a runtime one", answer.GetProperty("note").GetString(), StringComparison.Ordinal);
        Assert.Contains("a new major included", answer.GetProperty("note").GetString(), StringComparison.Ordinal);
    }

    // ---- get_outdated_rollup -------------------------------------------------------------------

    private static async Task<JsonElement> RollupAsync(
        AgentReadService reads, AgentContext ctx, Guid? clientId = null, string? contains = null,
        int? limit = 500, int? offset = null, int? directLimit = 200, int? directOffset = null) =>
        Json(await FindingsTools.GetOutdatedRollupAsync(reads, ctx, clientId, contains, limit, offset, directLimit, directOffset));

    [SkippableFact]
    public async Task The_rollup_agrees_with_every_projects_own_sbomStaleness_list()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var rollup = await RollupAsync(reads, ctx);
        var projects = rollup.GetProperty("projects").EnumerateArray().ToArray();
        Assert.Equal(6, rollup.GetProperty("projectsInScope").GetInt32());
        Assert.Equal(
            new[] { w.GameA, w.GameB, w.Server, w.Flat }.Order(),
            projects.Select(p => p.GetProperty("projectId").GetGuid()).Order());

        foreach (var p in projects)
        {
            var id = p.GetProperty("projectId").GetGuid();
            var own = Json(await FindingsTools.GetScoreCategoryAsync(reads, ctx, id, "sbomStaleness", limit: 500));

            // The count, and the commit it is about.
            Assert.Equal(own.GetProperty("total").GetInt32(), p.GetProperty("outdated").GetInt32());
            Assert.Equal(own.GetProperty("commitSha").GetString(), p.GetProperty("commitSha").GetString());
            Assert.Equal(own.GetProperty("contribution").GetDouble(), p.GetProperty("contribution").GetDouble());

            // The packages, and what each says about this project.
            var mine = own.GetProperty("items").EnumerateArray()
                .ToDictionary(i => $"{i.GetProperty("purl").GetString()}>{i.GetProperty("latestVersion").GetString()}");
            var listed = rollup.GetProperty("packages").EnumerateArray()
                .SelectMany(g => g.GetProperty("projects").EnumerateArray()
                    .Where(o => o.GetProperty("projectId").GetGuid() == id)
                    .Select(o => (Key: $"{g.GetProperty("purl").GetString()}@{g.GetProperty("version").GetString()}>{g.GetProperty("latestVersion").GetString()}", Occurrence: o)))
                .ToArray();
            Assert.Equal(mine.Keys.Order(), listed.Select(l => l.Key).Order());
            foreach (var (key, o) in listed)
            {
                var item = mine[key];
                Assert.Equal(item.GetProperty("devDependency").GetBoolean(), o.GetProperty("devDependency").GetBoolean());
                Assert.Equal(item.GetProperty("stale").GetBoolean(), o.GetProperty("stale").GetBoolean());
                Assert.Equal(item.GetProperty("direct").ToString(), o.GetProperty("direct").ToString());
            }
        }

        // Neither the PR build's extra package, nor another client's, nor the disabled project's.
        var names = Names(rollup.GetProperty("packages"));
        Assert.DoesNotContain("PrOnly", names);
        Assert.DoesNotContain("NotScored", names);
        Assert.DoesNotContain("Vulnerable", names);
        var notScored = rollup.GetProperty("notScored").EnumerateArray().Select(n => n.GetProperty("projectId").GetGuid()).ToArray();
        Assert.Equal(new[] { w.Disabled, w.NoBuild }.Order(), notScored.Order());
    }

    [SkippableFact]
    public async Task The_rollup_groups_shared_packages_and_says_what_each_direct_upgrade_could_clear()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var rollup = await RollupAsync(reads, ctx, clientId: w.ClientId);
        var packages = rollup.GetProperty("packages");

        // Shared by both games (and xunit by the server too), most-shared first.
        var xunit = ByName(packages, "xunit");
        Assert.Equal(3, xunit.GetProperty("projectCount").GetInt32());
        Assert.Equal("direct", xunit.GetProperty("direct").GetString());
        Assert.Equal("dev", xunit.GetProperty("devDependency").GetString());
        Assert.Equal(3, packages[0].GetProperty("projectCount").GetInt32());
        var json = ByName(packages, "Newtonsoft.Json");
        Assert.Equal(2, json.GetProperty("projectCount").GetInt32());
        Assert.True(json.GetProperty("stale").GetBoolean());
        Assert.Equal(["Microsoft.NET.Test.Sdk"], json.GetProperty("pulledInBy").EnumerateArray().Select(e => e.GetString()));
        // The npm scope is part of the name a person types.
        Assert.Equal("transitive", ByName(packages, "undici-types").GetProperty("direct").GetString());
        Assert.Equal(["@types/node"], ByName(packages, "undici-types").GetProperty("pulledInBy").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal("unknown", ByName(packages, "Loose").GetProperty("direct").GetString());
        Assert.Equal("runtime", ByName(packages, "Shared").GetProperty("devDependency").GetString());

        var directs = rollup.GetProperty("directDependencies");
        void Clears(string name, int items, int solely, int projects)
        {
            var d = ByName(directs, name);
            Assert.Equal(items, d.GetProperty("items").GetInt32());
            Assert.Equal(solely, d.GetProperty("solelyVia").GetInt32());
            Assert.Equal(projects, d.GetProperty("projectCount").GetInt32());
        }
        Clears("xunit", items: 5, solely: 5, projects: 3);                     // itself + core, assert, ext.core, ext.exec
        Clears("Microsoft.NET.Test.Sdk", items: 4, solely: 4, projects: 2);    // itself + host, json, coverage
        Clears("@types/node", items: 2, solely: 2, projects: 2);
        // Shared comes in through two direct dependencies, so neither is its only lever.
        Clears("App.Lib", items: 1, solely: 0, projects: 2);
        Clears("Other.Lib", items: 1, solely: 0, projects: 2);
        // System.Memory is direct AND pulled in, so CodeAnalysis is not its only lever.
        Clears("Microsoft.CodeAnalysis.CSharp", items: 3, solely: 2, projects: 1);
        Assert.True(ByName(directs, "xunit").GetProperty("outdated").GetBoolean());
        Assert.False(ByName(directs, "App.Lib").GetProperty("outdated").GetBoolean());
        Assert.Contains("Newtonsoft.Json 13.0.1 → 13.0.4",
            ByName(directs, "Microsoft.NET.Test.Sdk").GetProperty("packages").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal("xunit", directs[0].GetProperty("name").GetString());

        // The flat SBOM's package cannot be placed, and is counted as such.
        Assert.Equal(1, rollup.GetProperty("unattributed").GetInt32());
    }

    [SkippableFact]
    public async Task The_rollup_is_scoped_paged_and_filtered()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();

        // A project token sees its own project, never its siblings or another client's.
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.GameA)));
        var mine = await RollupAsync(reads, ctx);
        Assert.Equal(1, mine.GetProperty("projectsInScope").GetInt32());
        Assert.All(mine.GetProperty("packages").EnumerateArray(), g => Assert.Equal(1, g.GetProperty("projectCount").GetInt32()));
        Assert.Equal(12, mine.GetProperty("packagesTotal").GetInt32());

        var elsewhere = await RollupAsync(reads, ctx, clientId: w.OtherClientId);
        Assert.Equal(0, elsewhere.GetProperty("projectsInScope").GetInt32());
        Assert.Empty(elsewhere.GetProperty("packages").EnumerateArray());
        Assert.Contains("No project of that client", elsewhere.GetProperty("note").GetString(), StringComparison.Ordinal);

        var (clientReads, clientCtx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));
        var first = await RollupAsync(clientReads, clientCtx, limit: 5, directLimit: 2);
        Assert.Equal(5, first.GetProperty("packagesReturned").GetInt32());
        Assert.True(first.GetProperty("packagesTruncated").GetBoolean());
        Assert.Equal(2, first.GetProperty("directReturned").GetInt32());
        Assert.True(first.GetProperty("directTruncated").GetBoolean());
        var second = await RollupAsync(clientReads, clientCtx, limit: 5, offset: 5, directLimit: 2, directOffset: 2);
        Assert.Empty(Names(first.GetProperty("packages")).Intersect(Names(second.GetProperty("packages"))));
        Assert.Empty(Names(first.GetProperty("directDependencies")).Intersect(Names(second.GetProperty("directDependencies"))));

        // 'contains' also finds what a direct dependency pulls in.
        var viaXunit = await RollupAsync(clientReads, clientCtx, contains: "xunit");
        Assert.Equal(5, viaXunit.GetProperty("packagesMatching").GetInt32());
        Assert.Equal(["xunit"], Names(viaXunit.GetProperty("directDependencies")));
        Assert.True(viaXunit.GetProperty("packagesTotal").GetInt32() > 5);
    }

    // ---- Ingest records the root ---------------------------------------------------------------

    [SkippableFact]
    public async Task Ingest_records_the_sbom_roots_direct_list_only_when_it_names_a_component()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = ApiBSupport.Suffix();
        Guid projectId, userId; string clientName, projectName;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var user = new User { Login = $"dep-{s}", DisplayName = "dep", Email = $"dep{s}@e.test", IsApproved = true };
            var client = new Client { Name = $"dep-{s}" };
            var project = new Project { ClientId = client.Id, Name = $"depp-{s}" };
            db.Users.Add(user); db.Clients.Add(client); db.Projects.Add(project);
            await db.SaveChangesAsync();
            (projectId, userId, clientName, projectName) = (project.Id, user.Id, client.Name, project.Name);
        }
        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(projectId, "dep-tok", userId, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        async Task<Dictionary<string, bool?>> IngestAsync(string version, string? root)
        {
            var json = $$"""
                {"client":"{{clientName}}","project":"{{projectName}}","version":"{{version}}","commitSha":"{{s}}{{version}}",
                 "components":[{"purl":"pkg:nuget/A@1.0.0","name":"A","version":"1.0.0"},
                               {"purl":"pkg:nuget/B@1.0.0","name":"B","version":"1.0.0"}],
                 "dependencies":[{"parentPurl":"pkg:nuget/A@1.0.0","childPurl":"pkg:nuget/B@1.0.0"}]
                 {{(root is null ? "" : $",\"rootDependencies\":{root}")}}}
                """;
            var resp = await http.PostAsync("/ingest/sbom", new StringContent(json, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            using var scope = _fx.Scope();
            var db = _fx.Db(scope);
            return await db.SbomComponents.AsNoTracking()
                .Where(c => db.SbomSnapshots.Any(sn => sn.Id == c.SbomSnapshotId
                    && db.ComponentVersions.Any(v => v.Id == sn.ComponentVersionId && v.ProjectId == projectId && v.VersionString == version)))
                .ToDictionaryAsync(c => c.Name, c => c.Direct);
        }

        var recorded = await IngestAsync("1", """["pkg:nuget/A@1.0.0"]""");
        Assert.True(recorded["A"]);
        Assert.False(recorded["B"]);

        var absent = await IngestAsync("2", null);
        Assert.Null(absent["A"]);
        Assert.Null(absent["B"]);

        // A root whose every reference dangles says nothing, so nothing is recorded.
        var dangling = await IngestAsync("3", """["pkg:nuget/Elsewhere@9"]""");
        Assert.Null(dangling["A"]);
    }
}
