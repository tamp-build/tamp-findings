using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;
using Tamp.Findings.Mcp;
using static Tamp.Findings.Integration.Tests.ApiAHarness;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-321: dev dependencies count a fraction of a runtime one in sbomStaleness, and every
/// surface that explains the score agrees with the scorer about it.
///
/// The fixture mixes runtime and dev packages, outdated and stale, plus the near neighbours that
/// must NOT count: a vulnerable dev package (scored under cve) and a staleness-exempt dev package.
/// Two projects carry the same SBOM: one under a policy with no devFactor key (the default 0.25
/// applies — no stored policy is edited) and one whose policy sets devFactor 0.5.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class ApiBStalenessDevFactorTests
{
    private readonly DatabaseFixture _fx;
    public ApiBStalenessDevFactorTests(DatabaseFixture fx) => _fx = fx;

    // What the fixture counts: 3 runtime outdated (1 stale), 4 dev outdated (2 stale), of 10.
    private const int Components = 10;
    private const int OutdatedRuntime = 3, OutdatedDev = 4, StaleRuntime = 1, StaleDev = 2;

    private sealed record World(Guid ClientId, Guid DefaultProjectId, Guid TunedProjectId, string ClientName,
        string DefaultProjectName);

    private static RiskPolicyConfig Policy(double? devFactor) => new()
    {
        SchemaVersion = 2,
        Categories = new()
        {
            [RiskCategoryNames.SbomStaleness] = new()
            {
                Enabled = true, Max = 10,
                Weights = devFactor is { } f
                    ? new() { ["outdated"] = 0.5, ["stale"] = 2.0, [RiskScorer.DevFactorKey] = f }
                    : new() { ["outdated"] = 0.5, ["stale"] = 2.0 },
            },
            [RiskCategoryNames.Cve] = new() { Enabled = true, Max = 10, Weights = new() { ["critical"] = 0.5 } },
        },
    };

    private async Task<World> SeedAsync()
    {
        var s = ApiBSupport.Suffix();
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var now = DateTimeOffset.UtcNow;

        var client = new Client { Name = $"apib-dev-{s}" };
        db.Clients.Add(client);
        var defaulted = new RiskPolicy { Name = $"nodevkey-{s}", Config = Policy(devFactor: null) };
        var tuned = new RiskPolicy { Name = $"devhalf-{s}", Config = Policy(devFactor: 0.5) };
        db.RiskPolicies.AddRange(defaulted, tuned);
        var p1 = new Project { ClientId = client.Id, Name = $"d-{s}", RiskPolicyId = defaulted.Id };
        var p2 = new Project { ClientId = client.Id, Name = $"t-{s}", RiskPolicyId = tuned.Id };
        db.Projects.AddRange(p1, p2);

        foreach (var p in new[] { p1, p2 })
        {
            var cv = new ComponentVersion
            {
                ProjectId = p.Id, VersionString = "1.0.0", CommitSha = $"{s}{p.Name}", BranchName = "main",
                CreatedAt = now.AddHours(-1),
            };
            db.ComponentVersions.Add(cv);
            var snap = new SbomSnapshot { ComponentVersionId = cv.Id, ToolName = "syft", SpecVersion = "1.5" };
            db.SbomSnapshots.Add(snap);

            SbomComponent Pkg(string name, string? latest, bool dev, bool stale = false) => new()
            {
                SbomSnapshotId = snap.Id, Purl = $"pkg:nuget/{name}.{s}@1.0.0", Name = $"{name}.{s}", Version = "1.0.0",
                LatestVersion = latest, LatestReleasedAt = now.AddDays(stale ? -400 : -10), License = "MIT",
                DevDependency = dev,
            };

            var vulnerableDev = Pkg("VulnDev", "2.0.0", dev: true);
            db.SbomComponents.AddRange(
                Pkg("RtOutdatedA", "2.0.0", dev: false),
                Pkg("RtOutdatedB", "2.0.0", dev: false),
                Pkg("RtStale", "2.0.0", dev: false, stale: true),
                Pkg("DevOutdatedA", "2.0.0", dev: true),
                Pkg("DevOutdatedB", "2.0.0", dev: true),
                Pkg("DevStaleA", "2.0.0", dev: true, stale: true),
                Pkg("DevStaleB", "2.0.0", dev: true, stale: true),
                Pkg("Current", "1.0.0", dev: false),
                vulnerableDev,                              // outdated, but scored under cve
                Pkg("ExemptDev", "2.0.0", dev: true));      // outdated, staleness-VEX'd
            db.Vulnerabilities.Add(new Vulnerability
            {
                SbomComponentId = vulnerableDev.Id, AdvisoryId = $"CVE-{s}-{p.Name}", Severity = Severity.Low,
            });
            db.VexStatements.Add(new VexStatement
            {
                ProjectId = p.Id, Purl = $"pkg:nuget/ExemptDev.{s}", ComponentVersion = "1.0.0",
                AdvisoryId = VexStatement.StalenessAdvisoryId, Status = VexStatementStatus.NotAffected,
                Justification = VexJustification.BuildTimeOnly, AuthorUserId = Guid.NewGuid(),
            });
        }

        await db.SaveChangesAsync();
        return new World(client.Id, p1.Id, p2.Id, client.Name, p1.Name);
    }

    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    private static JsonElement Json(object o) => JsonSerializer.SerializeToElement(o, Web);

    private static (AgentReadService reads, AgentContext ctx) Services(IServiceScope scope, Guid clientId)
    {
        var ctx = new AgentContext();
        ctx.Attach(new AgentIdentity(Guid.NewGuid(), "agent", Principal.For(Guid.Empty, "agent:test", false, []),
            ScopeTarget.Client(clientId)));
        return (scope.ServiceProvider.GetRequiredService<AgentReadService>(), ctx);
    }

    private static async Task<(RiskInputs Inputs, RiskCategoryBreakdown Row)> ScorerAsync(IServiceScope scope, Guid projectId)
    {
        var (status, result) = await scope.ServiceProvider.GetRequiredService<GateDecisionService>().ForLatestAsync(projectId);
        Assert.Equal(GateDecisionStatus.Ok, status);
        return (result!.CurrentInputs!, result.CurrentRisk.Breakdown.Single(b => b.Key == RiskCategoryNames.SbomStaleness));
    }

    private static double Expected(double factor) =>
        (OutdatedRuntime + factor * OutdatedDev) / Components * 0.5
        + (StaleRuntime + factor * StaleDev) / Components * 2.0;

    [SkippableFact]
    public async Task The_builder_splits_dev_from_runtime_and_the_scorer_weighs_dev_at_the_default()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();

        var (i, row) = await ScorerAsync(scope, w.DefaultProjectId);

        Assert.Equal(Components, i.SbomComponents);
        Assert.Equal(OutdatedRuntime + OutdatedDev, i.SbomOutdated);
        Assert.Equal(OutdatedDev, i.SbomOutdatedDev);
        Assert.Equal(StaleRuntime + StaleDev, i.SbomStale);
        Assert.Equal(StaleDev, i.SbomStaleDev);
        Assert.Equal(Expected(0.25), row.SubScore, precision: 10);
    }

    [SkippableFact]
    public async Task get_score_category_reconciles_and_shows_the_split_and_the_factor()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, w.ClientId);
        var (i, row) = await ScorerAsync(scope, w.DefaultProjectId);

        var answer = Json(await FindingsTools.GetScoreCategoryAsync(reads, ctx, w.DefaultProjectId, "sbomStaleness", limit: 500));
        var si = answer.GetProperty("scorerInputs");

        // The count still equals the list: every outdated package is counted, dev ones at a fraction.
        Assert.Equal(i.SbomOutdated, answer.GetProperty("scorerCounted").GetInt32());
        Assert.Equal(i.SbomOutdated, answer.GetProperty("total").GetInt32());
        var items = answer.GetProperty("items").EnumerateArray().ToArray();
        Assert.Equal(i.SbomOutdated, items.Length);
        Assert.Equal(i.SbomOutdatedDev, items.Count(x => x.GetProperty("devDependency").GetBoolean()));
        Assert.Equal(i.SbomStaleDev, items.Count(x => x.GetProperty("devDependency").GetBoolean() && x.GetProperty("stale").GetBoolean()));
        Assert.Equal(OutdatedDev, answer.GetProperty("summary").GetProperty("devCount").GetInt32());

        Assert.Equal(OutdatedRuntime, si.GetProperty("outdatedRuntime").GetInt32());
        Assert.Equal(OutdatedDev, si.GetProperty("outdatedDev").GetInt32());
        Assert.Equal(StaleRuntime, si.GetProperty("staleRuntime").GetInt32());
        Assert.Equal(StaleDev, si.GetProperty("staleDev").GetInt32());
        Assert.Equal(0.25, si.GetProperty("devFactor").GetDouble());
        Assert.True(si.GetProperty("devFactorDefaulted").GetBoolean());

        // The working multiplies out to the scorer's sub-score and contribution.
        var components = si.GetProperty("components").GetInt32();
        var raw = si.GetProperty("weightedOutdated").GetDouble() / components * si.GetProperty("outdatedWeight").GetDouble()
                + si.GetProperty("weightedStale").GetDouble() / components * si.GetProperty("staleWeight").GetDouble();
        Assert.Equal(row.SubScore, raw, precision: 10);
        Assert.Equal(Math.Round(row.SubScore, 3), answer.GetProperty("subScore").GetDouble());
        Assert.Equal(Math.Round(Math.Min(1, raw) * row.EffectiveMax, 1), answer.GetProperty("contribution").GetDouble());

        Assert.Contains("A devDependency counts 0.25 of a runtime one", answer.GetProperty("note").GetString(), StringComparison.Ordinal);
        Assert.DoesNotContain("scorer counted", answer.GetProperty("note").GetString() ?? "", StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_policy_devFactor_is_used_where_one_is_set()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, w.ClientId);
        var (_, row) = await ScorerAsync(scope, w.TunedProjectId);

        Assert.Equal(Expected(0.5), row.SubScore, precision: 10);

        var answer = Json(await FindingsTools.GetScoreCategoryAsync(reads, ctx, w.TunedProjectId, "sbomStaleness"));
        var si = answer.GetProperty("scorerInputs");
        Assert.Equal(0.5, si.GetProperty("devFactor").GetDouble());
        Assert.False(si.GetProperty("devFactorDefaulted").GetBoolean());
        Assert.Equal(OutdatedRuntime + 0.5 * OutdatedDev, si.GetProperty("weightedOutdated").GetDouble());
    }

    [SkippableFact]
    public async Task The_rollup_says_how_many_of_each_projects_outdated_are_dev()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, w.ClientId);

        var rollup = Json(await FindingsTools.GetOutdatedRollupAsync(reads, ctx, w.ClientId, null, 500, null, 200, null));
        var projects = rollup.GetProperty("projects").EnumerateArray().ToArray();

        Assert.Equal(2, projects.Length);
        foreach (var p in projects)
        {
            Assert.Equal(OutdatedRuntime + OutdatedDev, p.GetProperty("outdated").GetInt32());
            Assert.Equal(OutdatedDev, p.GetProperty("outdatedDev").GetInt32());
        }
    }

    [SkippableFact]
    public async Task The_hub_page_working_and_aggregates_give_the_scorers_answer()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (_, row) = await ScorerAsync(scope, w.DefaultProjectId);

        // The hub (which the category page renders): its working is the scorer's.
        var hub = scope.ServiceProvider.GetRequiredService<ProjectHubQuery>();
        var data = await hub.LoadAsync(
            new ProjectRef(w.ClientId, w.ClientName, w.DefaultProjectId, w.DefaultProjectName, null, null), commitSha: null);
        Assert.NotNull(data);
        var terms = data!.SbomStalenessTerms;
        Assert.NotNull(terms);
        Assert.Equal((OutdatedRuntime, OutdatedDev, StaleRuntime, StaleDev), (terms!.OutdatedRuntime, terms.OutdatedDev, terms.StaleRuntime, terms.StaleDev));
        Assert.Equal(0.25, terms.DevFactor);
        Assert.True(terms.DevFactorDefaulted);
        var hubRow = data.Risk.Breakdown.Single(b => b.Key == RiskCategoryNames.SbomStaleness);
        Assert.Equal(row.SubScore, hubRow.SubScore, precision: 10);
        Assert.Equal(Math.Clamp(terms.RawSubScore, 0, 1), hubRow.SubScore, precision: 10);

        // The category page's rows carry the flag the scorer split on.
        var rows = await scope.ServiceProvider.GetRequiredService<CategoryFindingsQuery>()
            .SbomStalenessAllAsync(w.DefaultProjectId, null);
        Assert.Equal(OutdatedDev, rows.Count(r => r.Dev && r.ExemptVexId is null));
        Assert.Contains(rows, r => r.Dev && r.ExemptVexId is not null);

        // /aggregates scores the same split. It counts outdated without the staleness-VEX exemption
        // (it always has), so it is held to the same formula over its own counts, not to the hub.
        var admin = await UserAsync(_fx, admin: true);
        var agg = await GetJsonAsync(Http(_fx, admin), $"/aggregates?projectId={w.DefaultProjectId}");
        var aggRow = agg.GetProperty("risk").GetProperty("breakdown").EnumerateArray()
            .Single(b => b.GetProperty("key").GetString() == RiskCategoryNames.SbomStaleness);
        var aggExpected = (OutdatedRuntime + 0.25 * (OutdatedDev + 1)) / Components * 0.5
                        + (StaleRuntime + 0.25 * StaleDev) / Components * 2.0;
        Assert.Equal(Math.Round(aggExpected, 4), aggRow.GetProperty("subScore").GetDouble(), precision: 4);
    }
}
