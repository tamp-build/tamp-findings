using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;
using Tamp.Findings.Mcp;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// get_score_category (TFND-317): the items behind one score category, for the build get_score
/// scored.
///
/// The claim worth testing is that the list and the number agree — that what an agent is handed
/// as "the work behind these points" is the set the scorer counted, not a near neighbour of it. So
/// every count assertion here is against <see cref="GateDecisionService"/>'s own inputs for the
/// same build, and the fixture is built to make the near neighbours differ: a pull-request build
/// of the SAME commit carrying an extra finding, a dismissed finding, a vulnerable outdated package
/// (scored under cve, not staleness), a staleness-exempt one, a VEX-ruled-out CVE, and more
/// outdated packages than the category page's 100-row cap.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class ApiBMcpScoreCategoryTests
{
    private readonly DatabaseFixture _fx;
    public ApiBMcpScoreCategoryTests(DatabaseFixture fx) => _fx = fx;

    // Past the category page's 100-row cap, so a list that stopped there would be caught.
    private const int ExtraOutdated = 120;

    private sealed record World(
        Guid ClientId, Guid ProjectId, Guid NoDastProjectId, Guid DisabledProjectId,
        Guid FreshProjectId, Guid ForeignProjectId, string HeadSha, string PriorSha, Guid PrFindingId,
        Guid DismissedFindingId, string StaleRootPurl, string StaleChildPurl);

    private static RiskPolicyConfig EveryCategory(bool stalenessEnabled = true, bool withDast = true)
    {
        RiskCategoryConfig Cat(params (string Key, double W)[] w) =>
            new() { Enabled = true, Max = 1, Weights = w.ToDictionary(x => x.Key, x => x.W) };

        var config = new RiskPolicyConfig
        {
            SchemaVersion = 2,
            Licenses = new LicenseRules { Deny = ["GPL-3.0-only"] },
            Categories = new()
            {
                [RiskCategoryNames.Cve] = Cat(("critical", 0.5), ("high", 0.25), ("medium", 0.05), ("low", 0.01)),
                [RiskCategoryNames.Secrets] = Cat(("verified", 1), ("unverified", 0.1)),
                [RiskCategoryNames.SastSevere] = Cat(("critical", 0.1), ("high", 0.05)),
                [RiskCategoryNames.IacSevere] = Cat(("critical", 0.5), ("high", 0.2)),
                [RiskCategoryNames.Coverage] = Cat(("targetPercent", 80), ("unmeasuredScore", 1)),
                [RiskCategoryNames.SbomStaleness] = Cat(("outdated", 0.5), ("stale", 2)),
                [RiskCategoryNames.BaseImageAge] = Cat(("graceDays", 90), ("ceilingDays", 365)),
                [RiskCategoryNames.Tests] = Cat(("failureMultiplier", 5), ("anyFailureFloor", 0.1), ("unmeasuredScore", 1)),
                [RiskCategoryNames.License] = Cat(("denied", 0.5), ("strongCopyleft", 0.1), ("unknownPctMul", 0.2)),
                [RiskCategoryNames.SastLow] = Cat(("medium", 0.002), ("low", 0.0005)),
                [RiskCategoryNames.MissingScanners] = Cat(
                    ("sast", 1), ("secrets", 1), ("iac", 1), ("sbom", 1), ("coverage", 1), ("dast", 1), ("accessibility", 1)),
                [RiskCategoryNames.DastSevere] = Cat(("critical", 0.5), ("high", 0.2)),
                [RiskCategoryNames.DastLow] = Cat(("medium", 0.01), ("low", 0.005)),
                [RiskCategoryNames.Quality] = Cat(("high", 0.05), ("medium", 0.01), ("low", 0.001)),
                [RiskCategoryNames.Accessibility] = Cat(("severe", 0.2), ("moderate", 0.05), ("minor", 0.01)),
            },
        };
        config.Categories[RiskCategoryNames.SbomStaleness].Enabled = stalenessEnabled;
        if (!withDast) config.Categories.Remove(RiskCategoryNames.DastSevere);
        return config;
    }

    private async Task<World> SeedAsync()
    {
        var s = ApiBSupport.Suffix();
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var now = DateTimeOffset.UtcNow;

        var client = new Client { Name = $"apib-cat-{s}" };
        var otherClient = new Client { Name = $"apib-cat-o-{s}" };
        db.Clients.AddRange(client, otherClient);

        var every = new RiskPolicy { Name = $"every-{s}", Config = EveryCategory() };
        var noStaleness = new RiskPolicy { Name = $"nostale-{s}", Config = EveryCategory(stalenessEnabled: false) };
        var noDast = new RiskPolicy { Name = $"nodast-{s}", Config = EveryCategory(withDast: false) };
        db.RiskPolicies.AddRange(every, noStaleness, noDast);

        var project = new Project { ClientId = client.Id, Name = $"p-{s}", RiskPolicyId = every.Id };
        var defaultPolicy = new Project { ClientId = client.Id, Name = $"d-{s}", RiskPolicyId = noDast.Id };
        var disabled = new Project { ClientId = client.Id, Name = $"x-{s}", RiskPolicyId = noStaleness.Id };
        var fresh = new Project { ClientId = client.Id, Name = $"fresh-{s}" };
        var foreign = new Project { ClientId = otherClient.Id, Name = $"f-{s}" };
        db.Projects.AddRange(project, defaultPolicy, disabled, fresh, foreign);

        var headSha = $"{s}head";
        var priorSha = $"{s}prior";
        var prior = new ComponentVersion
        {
            ProjectId = project.Id, VersionString = "1.0.0", CommitSha = priorSha, BranchName = "main", CreatedAt = now.AddDays(-2),
        };
        var head = new ComponentVersion
        {
            ProjectId = project.Id, VersionString = "1.1.0", CommitSha = headSha, BranchName = "main", CreatedAt = now.AddHours(-1),
        };
        // The SAME commit, built on a pull-request branch. Re-resolving "the build" from the sha
        // picks this up; the scorer does not. Its finding must not reach the list.
        var pr = new ComponentVersion
        {
            ProjectId = project.Id, VersionString = "1.1.0-pr", CommitSha = headSha, BranchName = "feature/x",
            PullRequestRef = "7", CreatedAt = now,
        };
        var otherHead = new ComponentVersion { ProjectId = defaultPolicy.Id, VersionString = "1", CommitSha = $"{s}d", BranchName = "main" };
        var disabledHead = new ComponentVersion { ProjectId = disabled.Id, VersionString = "1", CommitSha = $"{s}x", BranchName = "main" };
        db.ComponentVersions.AddRange(prior, head, pr, otherHead, disabledHead);

        Finding F(Guid build, ScannerKind sc, string rule, Severity sev, string? sub = null,
            FindingStatus status = FindingStatus.Open) => new()
        {
            ComponentVersionId = build, Hash = $"{rule}{s}", Scanner = sc, RuleId = rule, Severity = sev,
            Title = rule, Description = "desc", FilePath = $"src/{rule}.cs", Line = 3, Snippet = "snip",
            SubCategory = sub, Status = status, FirstSeen = now, LastSeen = now,
        };

        var prFinding = F(pr.Id, ScannerKind.OpenGrep, "pr-only", Severity.Critical);
        // Accepted, not Suppressed: the hourly suppression sweep reopens a Suppressed row no
        // suppression covers, and it runs in the test host — that made this fixture flaky.
        var dismissed = F(head.Id, ScannerKind.OpenGrep, "dismissed", Severity.Critical, status: FindingStatus.Accepted);
        db.Findings.AddRange(
            F(prior.Id, ScannerKind.OpenGrep, "prior-crit", Severity.Critical),
            F(head.Id, ScannerKind.OpenGrep, "crit-a", Severity.Critical),
            F(head.Id, ScannerKind.OpenGrep, "crit-b", Severity.Critical),
            F(head.Id, ScannerKind.OpenGrep, "high-a", Severity.High),
            F(head.Id, ScannerKind.OpenGrep, "medium-a", Severity.Medium),
            F(head.Id, ScannerKind.TruffleHog, "secret-a", Severity.Critical),
            F(head.Id, ScannerKind.Trivy, "iac-a", Severity.High, "misconfiguration"),
            F(head.Id, ScannerKind.Zap, "dast-high", Severity.High),
            F(head.Id, ScannerKind.Zap, "dast-medium", Severity.Medium),
            F(head.Id, ScannerKind.AxeCore, "a11y-high", Severity.High),
            F(head.Id, ScannerKind.SonarQube, "smell", Severity.Medium, "code_smell"),
            F(otherHead.Id, ScannerKind.Zap, "dast-other", Severity.High),
            dismissed, prFinding);

        // ---- SBOM ----------------------------------------------------------------------------
        var snap = new SbomSnapshot { ComponentVersionId = head.Id, ToolName = "syft", SpecVersion = "1.5" };
        db.SbomSnapshots.Add(snap);
        SbomComponent Pkg(string name, string ver, string? latest, string? license = "MIT", DateTimeOffset? released = null) => new()
        {
            SbomSnapshotId = snap.Id, Purl = $"pkg:nuget/{name}.{s}@{ver}", Name = $"{name}.{s}", Version = ver,
            LatestVersion = latest, LatestReleasedAt = released ?? now.AddDays(-10), License = license,
        };
        var outdated = Pkg("Outdated", "1.0.0", "2.0.0");
        var stale = Pkg("Stale", "1.0.0", "3.0.0", released: now.AddDays(-400));
        var vulnerable = Pkg("Vulnerable", "1.0.0", "1.5.0");        // outdated, but scored under cve
        var exempt = Pkg("Exempt", "1.0.0", "1.1.0");                // outdated, staleness-VEX'd
        var current = Pkg("Current", "1.0.0", "1.0.0");
        var denied = Pkg("Copyleft", "1.0.0", "1.0.0", license: "GPL-3.0-only");
        var unknown = Pkg("Mystery", "1.0.0", "1.0.0", license: null);
        db.SbomComponents.AddRange(outdated, stale, vulnerable, exempt, current, denied, unknown);
        for (var n = 0; n < ExtraOutdated; n++)
            db.SbomComponents.Add(Pkg($"Many{n:D3}", "1.0.0", "1.0.1"));
        // stale ── outdated: one bump of the root clears both.
        db.SbomDependencies.Add(new SbomDependency { SbomSnapshotId = snap.Id, ParentComponentId = stale.Id, ChildComponentId = outdated.Id });

        db.Vulnerabilities.AddRange(
            new Vulnerability { SbomComponentId = vulnerable.Id, AdvisoryId = $"CVE-{s}-1", Severity = Severity.Critical, FixedInVersion = "1.5.0" },
            new Vulnerability { SbomComponentId = vulnerable.Id, AdvisoryId = $"CVE-{s}-2", Severity = Severity.High },
            new Vulnerability { SbomComponentId = current.Id, AdvisoryId = $"CVE-{s}-3", Severity = Severity.Medium });
        db.VexStatements.AddRange(
            new VexStatement
            {
                ProjectId = project.Id, Purl = $"pkg:nuget/Current.{s}", ComponentVersion = "1.0.0",
                AdvisoryId = $"CVE-{s}-3", Status = VexStatementStatus.NotAffected,
                Justification = VexJustification.VulnerableCodeNotInExecutePath, AuthorUserId = Guid.NewGuid(),
            },
            new VexStatement
            {
                ProjectId = project.Id, Purl = $"pkg:nuget/Exempt.{s}", ComponentVersion = "1.0.0",
                AdvisoryId = VexStatement.StalenessAdvisoryId, Status = VexStatementStatus.NotAffected,
                Justification = VexJustification.BuildTimeOnly, AuthorUserId = Guid.NewGuid(),
            });

        // ---- Coverage, tests, image, receipts ------------------------------------------------
        var rep = new CoverageReport { ComponentVersionId = head.Id, CoveredSequences = 6, TotalSequences = 20, ToolName = "coverlet" };
        db.CoverageReports.Add(rep);
        var module = new CoverageModule { CoverageReportId = rep.Id, Name = "App.dll", CoveredSequences = 6, TotalSequences = 20 };
        var legacy = new CoverageModule { CoverageReportId = rep.Id, Name = "Legacy.dll", CoveredSequences = 1, TotalSequences = 4, SequenceCoverage = 25 };
        db.CoverageModules.AddRange(module, legacy);
        var big = new CoverageSourceFile { CoverageReportId = rep.Id, RelativePath = "src/Big.cs" };
        var small = new CoverageSourceFile { CoverageReportId = rep.Id, RelativePath = "src/Small.cs" };
        db.CoverageSourceFiles.AddRange(big, small);
        db.CoverageClasses.AddRange(
            new CoverageClass { CoverageModuleId = module.Id, CoverageSourceFileId = big.Id, FullName = "App.Big", CoveredSequences = 2, TotalSequences = 14 },
            new CoverageClass { CoverageModuleId = module.Id, CoverageSourceFileId = small.Id, FullName = "App.Small", CoveredSequences = 4, TotalSequences = 6 });

        var run = new TestRunReport
        {
            ComponentVersionId = head.Id, ToolName = "trx", ToolVersion = "1", TotalCount = 10, PassedCount = 8,
            FailedCount = 2, CompletedAt = now,
        };
        db.TestRunReports.Add(run);
        var suite = new TestSuiteResult { TestRunReportId = run.Id, AssemblyName = "App.Tests", ClassName = "C", TotalCount = 10, PassedCount = 8, FailedCount = 2 };
        db.TestSuiteResults.Add(suite);
        db.TestCaseResults.AddRange(
            new TestCaseResult { TestSuiteResultId = suite.Id, Name = "Fails_one", Outcome = TestOutcome.Failed, ErrorMessage = "Expected 1\r\nActual 2", ErrorStackTrace = "at x" },
            new TestCaseResult { TestSuiteResultId = suite.Id, Name = "Fails_two", Outcome = TestOutcome.Failed });

        db.ContainerImages.Add(new ContainerImage
        {
            ComponentVersionId = head.Id, Reference = $"img-{s}:1", BaseImageReference = "debian:12",
            BaseImageCreatedAt = now.AddDays(-200), InspectedAt = now,
        });

        foreach (var kind in new[] { ScannerKind.OpenGrep, ScannerKind.OsvScanner })
        {
            db.ScanRunReceipts.Add(new ScanRunReceipt
            {
                ComponentVersionId = head.Id, Scanner = kind, Status = ScanRunStatus.Succeeded, FindingsCount = 1,
                ToolName = kind.ToString(), StartedAt = now.AddMinutes(-2), CompletedAt = now.AddMinutes(-1),
            });
        }

        await db.SaveChangesAsync();
        return new World(
            client.Id, project.Id, defaultPolicy.Id, disabled.Id, fresh.Id, foreign.Id, headSha, priorSha,
            prFinding.Id, dismissed.Id, stale.Purl, outdated.Purl);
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

    private static async Task<JsonElement> CategoryAsync(
        AgentReadService reads, AgentContext ctx, Guid projectId, string key,
        string? commitSha = null, string? contains = null, string? purl = null, int? limit = null, int? offset = null) =>
        Json(await FindingsTools.GetScoreCategoryAsync(reads, ctx, projectId, key, commitSha, contains, purl, limit, offset));

    // The scorer's own inputs for the build get_score scores — what every count is held to.
    private static async Task<RiskInputs> ScorerInputsAsync(IServiceScope scope, Guid projectId)
    {
        var (status, result) = await scope.ServiceProvider.GetRequiredService<GateDecisionService>().ForLatestAsync(projectId);
        Assert.Equal(GateDecisionStatus.Ok, status);
        return result!.CurrentInputs!;
    }

    private static string[] Strings(JsonElement items, string property) =>
        items.EnumerateArray().Select(i => i.GetProperty(property).GetString() ?? "").ToArray();

    // ---- The list agrees with the number ------------------------------------------------------

    [SkippableFact]
    public async Task sbomStaleness_lists_exactly_the_components_the_scorer_counted_past_the_page_cap()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.ProjectId)));
        var inputs = await ScorerInputsAsync(scope, w.ProjectId);

        var all = await CategoryAsync(reads, ctx, w.ProjectId, "sbomStaleness", limit: 500);

        // Outdated + Stale + the extras. Not the vulnerable one (cve's), not the exempt one.
        Assert.Equal(2 + ExtraOutdated, inputs.SbomOutdated);
        Assert.Equal(inputs.SbomOutdated, all.GetProperty("total").GetInt32());
        Assert.Equal(inputs.SbomOutdated, all.GetProperty("scorerCounted").GetInt32());
        Assert.Equal(inputs.SbomOutdated, all.GetProperty("items").GetArrayLength());
        Assert.Equal(inputs.SbomStale, all.GetProperty("scorerInputs").GetProperty("stale").GetInt32());
        Assert.Equal("outdatedPackage", all.GetProperty("itemKind").GetString());
        Assert.Equal(w.HeadSha, all.GetProperty("commitSha").GetString());

        var names = Strings(all.GetProperty("items"), "name");
        Assert.DoesNotContain(names, n => n.StartsWith("Vulnerable", StringComparison.Ordinal));
        Assert.DoesNotContain(names, n => n.StartsWith("Exempt", StringComparison.Ordinal));
        Assert.Equal(1, all.GetProperty("summary").GetProperty("exempt").GetInt32());

        // Stale sorts first and says so.
        var first = all.GetProperty("items")[0];
        Assert.StartsWith("Stale", first.GetProperty("name").GetString(), StringComparison.Ordinal);
        Assert.True(first.GetProperty("stale").GetBoolean());

        // The same rows the category page reads, minus the exempt ones it greys out.
        var page = await scope.ServiceProvider.GetRequiredService<CategoryFindingsQuery>()
            .SbomStalenessAllAsync(w.ProjectId, w.HeadSha);
        Assert.Equal(page.Count(c => c.ExemptVexId is null), all.GetProperty("total").GetInt32());
        Assert.DoesNotContain("scorer counted", all.GetProperty("note").GetString() ?? "", StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_long_list_is_capped_reported_and_pageable()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var first = await CategoryAsync(reads, ctx, w.ProjectId, "sbomStaleness");
        Assert.Equal(100, first.GetProperty("returned").GetInt32());
        Assert.True(first.GetProperty("truncated").GetBoolean());
        Assert.Equal(2 + ExtraOutdated, first.GetProperty("total").GetInt32());

        var rest = await CategoryAsync(reads, ctx, w.ProjectId, "sbomStaleness", offset: 100);
        Assert.Equal(2 + ExtraOutdated - 100, rest.GetProperty("returned").GetInt32());
        Assert.False(rest.GetProperty("truncated").GetBoolean());
        Assert.Empty(Strings(first.GetProperty("items"), "purl").Intersect(Strings(rest.GetProperty("items"), "purl")));

        // A filter narrows 'matching' and leaves 'total' alone.
        var filtered = await CategoryAsync(reads, ctx, w.ProjectId, "sbomStaleness", contains: "many00");
        Assert.Equal(10, filtered.GetProperty("matching").GetInt32());
        Assert.Equal(2 + ExtraOutdated, filtered.GetProperty("total").GetInt32());
    }

    [SkippableFact]
    public async Task sbomStaleness_gives_the_closure_of_a_named_component()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var answer = await CategoryAsync(reads, ctx, w.ProjectId, "sbomStaleness", purl: w.StaleChildPurl);
        var closure = answer.GetProperty("closure");

        Assert.Contains(closure.EnumerateArray(), c => c.GetProperty("asked").GetBoolean() && c.GetProperty("purl").GetString() == w.StaleChildPurl);
        Assert.Contains(closure.EnumerateArray(), c => c.GetProperty("purl").GetString() == w.StaleRootPurl);

        var elsewhere = await CategoryAsync(reads, ctx, w.ProjectId, "cve", purl: w.StaleChildPurl);
        Assert.Contains("only applies to sbomStaleness", elsewhere.GetProperty("note").GetString(), StringComparison.Ordinal);

        var missing = await CategoryAsync(reads, ctx, w.ProjectId, "sbomStaleness", purl: "pkg:nuget/Nope@1");
        Assert.Contains("not a component", missing.GetProperty("note").GetString(), StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task cve_lists_what_the_scorer_counted_and_leaves_out_what_VEX_ruled_out()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.ProjectId)));
        var inputs = await ScorerInputsAsync(scope, w.ProjectId);

        var cve = await CategoryAsync(reads, ctx, w.ProjectId, "cve");
        var counted = inputs.CveCritical + inputs.CveHigh + inputs.CveMedium + inputs.CveLow;

        Assert.Equal(2, counted);
        Assert.Equal(counted, cve.GetProperty("total").GetInt32());
        Assert.Equal(counted, cve.GetProperty("scorerCounted").GetInt32());
        Assert.Equal(1, cve.GetProperty("summary").GetProperty("vexSuppressed").GetInt32());
        Assert.DoesNotContain(Strings(cve.GetProperty("items"), "advisoryId"), a => a.EndsWith("-3", StringComparison.Ordinal));
        Assert.Equal("Critical", cve.GetProperty("items")[0].GetProperty("severity").GetString());
        Assert.Equal("1.5.0", cve.GetProperty("items")[0].GetProperty("fixedIn").GetString());
    }

    [SkippableFact]
    public async Task sastSevere_lists_the_open_findings_the_scorer_counted_and_not_the_pr_builds()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.ProjectId)));
        var inputs = await ScorerInputsAsync(scope, w.ProjectId);

        var sast = await CategoryAsync(reads, ctx, w.ProjectId, "sastSevere");
        var ids = sast.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).ToArray();

        Assert.Equal(3, inputs.SastCritical + inputs.SastHigh);
        Assert.Equal(inputs.SastCritical + inputs.SastHigh, sast.GetProperty("total").GetInt32());
        Assert.Equal(inputs.SastCritical + inputs.SastHigh, sast.GetProperty("scorerCounted").GetInt32());
        // The pull-request build shares the head's sha; the scorer never judged it.
        Assert.DoesNotContain(w.PrFindingId, ids);
        // Dismissed rows are tallied, not listed.
        Assert.DoesNotContain(w.DismissedFindingId, ids);
        Assert.Equal(1, sast.GetProperty("summary").GetProperty("notCounted").GetProperty("Accepted").GetInt32());
        Assert.Equal("finding", sast.GetProperty("itemKind").GetString());
    }

    [SkippableFact]
    public async Task The_figures_are_the_ones_get_score_reports()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.ProjectId)));

        var score = Json(await FindingsTools.GetScoreAsync(reads, ctx, w.ProjectId));
        foreach (var row in score.GetProperty("categories").EnumerateArray())
        {
            var key = row.GetProperty("key").GetString()!;
            var detail = await CategoryAsync(reads, ctx, w.ProjectId, key);

            Assert.Equal(row.GetProperty("contribution").GetDouble(), detail.GetProperty("contribution").GetDouble());
            Assert.Equal(row.GetProperty("subScore").GetDouble(), detail.GetProperty("subScore").GetDouble());
            Assert.Equal(row.GetProperty("saturated").GetBoolean(), detail.GetProperty("saturated").GetBoolean());
            Assert.Equal(row.GetProperty("effectiveMax").GetDouble(), detail.GetProperty("effectiveMax").GetDouble());
            Assert.Equal(row.GetProperty("enabled").GetBoolean(), detail.GetProperty("enabled").GetBoolean());
            Assert.Equal(score.GetProperty("commitSha").GetString(), detail.GetProperty("commitSha").GetString());
        }
    }

    [SkippableFact]
    public async Task Every_category_key_answers_with_its_own_kind_of_item()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.ProjectId)));
        var inputs = await ScorerInputsAsync(scope, w.ProjectId);

        var kinds = new Dictionary<string, string>();
        foreach (var key in RiskCategoryNames.All)
        {
            var detail = await CategoryAsync(reads, ctx, w.ProjectId, key);
            Assert.True(detail.GetProperty("enabled").GetBoolean(), key);
            kinds[key] = detail.GetProperty("itemKind").GetString()!;

            // Wherever the scorer's figure is a count, the list holds that many.
            if (detail.GetProperty("scorerCounted").ValueKind == JsonValueKind.Number)
                Assert.Equal(detail.GetProperty("scorerCounted").GetInt32(), detail.GetProperty("total").GetInt32());
        }

        Assert.Equal("file", kinds["coverage"]);
        Assert.Equal("testFailure", kinds["tests"]);
        Assert.Equal("package", kinds["license"]);
        Assert.Equal("scannerClass", kinds["missingScanners"]);
        Assert.Equal("image", kinds["baseImageAge"]);
        Assert.Equal("finding", kinds["accessibility"]);
        Assert.Equal("finding", kinds["dastSevere"]);

        // Coverage: biggest uncovered file first, and the module that had no file detail as itself.
        var coverage = await CategoryAsync(reads, ctx, w.ProjectId, "coverage");
        Assert.Equal("src/Big.cs", coverage.GetProperty("items")[0].GetProperty("path").GetString());
        Assert.Contains(Strings(coverage.GetProperty("items"), "path"), p => p == "Legacy.dll");

        // Tests: the failed cases, with only the first line of the message.
        var tests = await CategoryAsync(reads, ctx, w.ProjectId, "tests");
        Assert.Equal(inputs.TestsFailed, tests.GetProperty("total").GetInt32());
        Assert.Contains(tests.GetProperty("items").EnumerateArray(), t => t.GetProperty("message").GetString() == "Expected 1");

        // License: the denied and the unknown package, each once.
        var license = await CategoryAsync(reads, ctx, w.ProjectId, "license");
        Assert.Equal(inputs.LicenseDenied + inputs.LicenseStrongCopyleft + inputs.LicenseUnknown, license.GetProperty("total").GetInt32());
        Assert.Equal("Denied", license.GetProperty("items")[0].GetProperty("tier").GetString());

        // Missing scanners: the scorer's expectation list, missing first.
        var scanners = await CategoryAsync(reads, ctx, w.ProjectId, "missingScanners");
        Assert.False(scanners.GetProperty("items")[0].GetProperty("ran").GetBoolean());
        Assert.Equal(7, scanners.GetProperty("scorerInputs").GetProperty("expected").GetInt32());

        // Base image: the inspected image and the age the scorer used.
        var image = await CategoryAsync(reads, ctx, w.ProjectId, "baseImageAge");
        Assert.Equal(inputs.BaseImageAgeDays, image.GetProperty("items")[0].GetProperty("baseImageAgeDays").GetInt32());

        // Quality carries the findings and the gate verdict slot.
        var quality = await CategoryAsync(reads, ctx, w.ProjectId, "quality");
        Assert.Equal(1, quality.GetProperty("total").GetInt32());
        Assert.True(quality.GetProperty("summary").GetProperty("ran").GetBoolean());
    }

    [SkippableFact]
    public async Task When_the_list_and_the_scorers_count_differ_the_answer_says_why()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using (var seed = _fx.Scope())
        {
            var db = _fx.Db(seed);
            var head = db.ComponentVersions.Single(v => v.ProjectId == w.ProjectId && v.CommitSha == w.HeadSha && v.PullRequestRef == null);

            // A Medium secret: the secrets category weighs Critical (verified) and High only.
            db.Findings.Add(new Finding
            {
                ComponentVersionId = head.Id, Hash = $"medsecret{w.HeadSha}", Scanner = ScannerKind.Trivy, RuleId = "med-secret",
                Severity = Severity.Medium, Title = "t", Description = "d", SubCategory = "secret",
            });
            // A failure the report counts with no case ingested for it.
            db.TestRunReports.Single(r => r.ComponentVersionId == head.Id).FailedCount = 3;
            // A second flavor of the same commit shipping the denied package again: the scorer
            // counts it per build, the list names it once.
            var flavor = new ComponentVersion
            {
                ProjectId = w.ProjectId, VersionString = "1.1.0", CommitSha = w.HeadSha, BranchName = "main",
                Flavor = "web", CreatedAt = head.CreatedAt.AddMinutes(-1),
            };
            db.ComponentVersions.Add(flavor);
            var snap = new SbomSnapshot { ComponentVersionId = flavor.Id, ToolName = "syft" };
            db.SbomSnapshots.Add(snap);
            var gpl = db.SbomComponents.Single(c => c.SbomSnapshot!.ComponentVersionId == head.Id && c.License == "GPL-3.0-only");
            db.SbomComponents.Add(new SbomComponent
            {
                SbomSnapshotId = snap.Id, Purl = gpl.Purl, Name = gpl.Name, Version = gpl.Version, License = gpl.License,
            });
            await db.SaveChangesAsync();
        }

        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var secrets = await CategoryAsync(reads, ctx, w.ProjectId, "secrets");
        Assert.Equal(2, secrets.GetProperty("total").GetInt32());
        Assert.Equal(1, secrets.GetProperty("scorerCounted").GetInt32());
        Assert.Contains("does not weight", secrets.GetProperty("note").GetString(), StringComparison.Ordinal);

        var tests = await CategoryAsync(reads, ctx, w.ProjectId, "tests");
        Assert.Equal(3, tests.GetProperty("scorerCounted").GetInt32());
        Assert.Contains("ingested individually", tests.GetProperty("note").GetString(), StringComparison.Ordinal);

        var license = await CategoryAsync(reads, ctx, w.ProjectId, "license");
        Assert.Equal(3, license.GetProperty("scorerCounted").GetInt32());
        Assert.Equal(2, license.GetProperty("total").GetInt32());
        Assert.Contains("once per build", license.GetProperty("note").GetString(), StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task An_unmeasured_build_says_so_rather_than_listing_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        // This project's only build carries one DAST finding and nothing else.
        async Task<string> NoteAsync(string key) =>
            (await CategoryAsync(reads, ctx, w.NoDastProjectId, key)).GetProperty("note").GetString() ?? "";

        Assert.Contains("No coverage report", await NoteAsync("coverage"), StringComparison.Ordinal);
        Assert.Contains("No test report", await NoteAsync("tests"), StringComparison.Ordinal);
        Assert.Contains("No container image", await NoteAsync("baseImageAge"), StringComparison.Ordinal);
        Assert.Contains("No SBOM", await NoteAsync("sbomStaleness"), StringComparison.Ordinal);
        Assert.Contains("unassessed, not clean", await NoteAsync("cve"), StringComparison.Ordinal);
        Assert.Contains("no SBOM", await NoteAsync("license"), StringComparison.Ordinal);
        Assert.Contains("remedy is the pipeline", await NoteAsync("missingScanners"), StringComparison.Ordinal);

        var dast = await CategoryAsync(reads, ctx, w.NoDastProjectId, "dastLow");
        Assert.Equal(0, dast.GetProperty("total").GetInt32());
    }

    // ---- Asking about a different build ------------------------------------------------------

    [SkippableFact]
    public async Task A_named_canonical_commit_is_scored_and_listed_as_that_build()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.ProjectId)));

        var prior = await CategoryAsync(reads, ctx, w.ProjectId, "sastSevere", commitSha: w.PriorSha);

        Assert.Equal(w.PriorSha, prior.GetProperty("commitSha").GetString());
        Assert.Equal(1, prior.GetProperty("total").GetInt32());
        Assert.Equal(1, prior.GetProperty("scorerCounted").GetInt32());
        Assert.Equal("prior-crit", prior.GetProperty("items")[0].GetProperty("ruleId").GetString());

        var unknown = await CategoryAsync(reads, ctx, w.ProjectId, "sastSevere", commitSha: "deadbeef");
        Assert.Contains("No canonical build", unknown.GetProperty("note").GetString(), StringComparison.Ordinal);
        Assert.False(unknown.TryGetProperty("items", out _));
    }

    // ---- Refusals and the not-scored states --------------------------------------------------

    [SkippableFact]
    public async Task A_project_outside_the_token_scope_gets_the_answer_get_score_gives()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Project(w.ClientId, w.ProjectId)));

        var foreign = await CategoryAsync(reads, ctx, w.ForeignProjectId, "sbomStaleness");
        var sibling = await CategoryAsync(reads, ctx, w.NoDastProjectId, "sbomStaleness");
        var score = Json(await FindingsTools.GetScoreAsync(reads, ctx, w.ForeignProjectId));

        Assert.Equal(score.GetProperty("error").GetString(), foreign.GetProperty("error").GetString());
        Assert.Equal(score.GetProperty("error").GetString(), sibling.GetProperty("error").GetString());
        // Even a bad key reveals nothing about a project the caller cannot see.
        var badKey = await CategoryAsync(reads, ctx, w.ForeignProjectId, "nope");
        Assert.Equal(score.GetProperty("error").GetString(), badKey.GetProperty("error").GetString());
    }

    [SkippableFact]
    public async Task An_unknown_key_is_refused_with_the_valid_keys_and_case_is_forgiven()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var bad = await CategoryAsync(reads, ctx, w.ProjectId, "staleness");
        var error = bad.GetProperty("error").GetString()!;
        Assert.Contains("not a score category", error, StringComparison.Ordinal);
        Assert.All(RiskCategoryNames.All, k => Assert.Contains(k, error, StringComparison.Ordinal));

        var loose = await CategoryAsync(reads, ctx, w.ProjectId, " SBOMSTALENESS ");
        Assert.Equal("sbomStaleness", loose.GetProperty("category").GetString());
    }

    [SkippableFact]
    public async Task A_disabled_category_is_not_scored_rather_than_scored_zero()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var disabled = await CategoryAsync(reads, ctx, w.DisabledProjectId, "sbomStaleness");
        Assert.False(disabled.GetProperty("enabled").GetBoolean());
        Assert.Contains("is disabled in policy", disabled.GetProperty("note").GetString(), StringComparison.Ordinal);
        Assert.Contains("different from scoring zero", disabled.GetProperty("note").GetString(), StringComparison.Ordinal);
        Assert.Equal(0, disabled.GetProperty("items").GetArrayLength());

        // A policy with no dast category at all — also not scored.
        var absent = await CategoryAsync(reads, ctx, w.NoDastProjectId, "dastSevere");
        Assert.False(absent.GetProperty("enabled").GetBoolean());
        Assert.Contains("is not scored for this project", absent.GetProperty("note").GetString(), StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_never_built_project_is_unscored_not_zero()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var (reads, ctx) = Services(scope, Agent(ScopeTarget.Client(w.ClientId)));

        var fresh = await CategoryAsync(reads, ctx, w.FreshProjectId, "cve");

        Assert.Contains("not a score of zero", fresh.GetProperty("note").GetString(), StringComparison.Ordinal);
        Assert.False(fresh.TryGetProperty("items", out _));
    }
}
