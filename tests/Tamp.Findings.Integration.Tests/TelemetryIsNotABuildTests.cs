using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Costs;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using static Tamp.Findings.Integration.Tests.ApiAHarness;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-299: telemetry must not stand in for a build.
///
/// On the lab, tamp-core's "ADR Rules Regenerate" workflow posted only
/// <c>POST /ingest/scan-usage</c> for a new commit. The usage ingest created a build for it, that
/// empty build became tamp-core's latest, and every gate on the hub, the portfolio and the
/// build evaluation read Unknown — no SBOM, no receipts, no coverage, no tests.
///
/// The usage itself still has to land: it is what the Costs page prices.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class TelemetryIsNotABuildTests
{
    private readonly DatabaseFixture _fx;
    public TelemetryIsNotABuildTests(DatabaseFixture fx) => _fx = fx;

    private sealed record Ctx(HttpClient Ingest, ProjectRef Project, string ShaA, string ShaB);

    private async Task<Ctx> SeedAsync()
    {
        var s = Sfx();
        Guid userId;
        ProjectRef pref;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var user = new User { Login = $"t299-{s}", DisplayName = "t", Email = $"t299{s}@e.test", IsApproved = true };
            var client = new Client { Name = $"t299-c-{s}" };
            var project = new Project { ClientId = client.Id, Name = $"t299-p-{s}" };
            db.Users.Add(user); db.Clients.Add(client); db.Projects.Add(project);
            await db.SaveChangesAsync();
            userId = user.Id;
            pref = new ProjectRef(client.Id, client.Name, project.Id, project.Name, null, null);
        }
        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(pref.ProjectId, "t299", userId, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new Ctx(http, pref, "a299a" + s + new string('1', 27), "b299b" + s + new string('2', 27));
    }

    private static async Task PostSbomAsync(Ctx c, string sha)
    {
        var json = $$"""
            {"client":"{{c.Project.ClientName}}","project":"{{c.Project.ProjectName}}","version":"1.0.0",
             "commitSha":"{{sha}}","branch":"main",
             "components":[{"purl":"pkg:nuget/Foo@1.0.0","name":"Foo","version":"1.0.0"}],
             "dependencies":[]}
            """;
        var resp = await c.Ingest.PostAsync("/ingest/sbom", new StringContent(json, Encoding.UTF8, "application/json"));
        Assert.True(resp.StatusCode == HttpStatusCode.OK, $"sbom ingest -> {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync()}");
    }

    // What the ADR Rules Regenerate workflow sends: one usage observation, nothing else.
    private static async Task<Guid> PostUsageAsync(Ctx c, string sha, string adapter = "adr-rules-regenerate")
    {
        var body = new
        {
            client = c.Project.ClientName, project = c.Project.ProjectName, version = "1.0.0",
            commitSha = sha, branch = "main",
            usage = new[]
            {
                new
                {
                    adapter, modelId = "claude-opus-4-8", provider = "anthropic", capability = "adr-rules",
                    inputTokens = 120_000L, outputTokens = 8_000L, latencyMs = 4200.0,
                    observedAt = DateTimeOffset.UtcNow,
                },
            },
        };
        var resp = await c.Ingest.PostAsJsonAsync("/ingest/scan-usage", body);
        Assert.True(resp.StatusCode == HttpStatusCode.OK, $"usage ingest -> {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync()}");
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, json.GetProperty("observations").GetInt32());
        return json.GetProperty("componentVersionId").GetGuid();
    }

    private async Task<JsonElement> EvaluateAsync(Guid projectId)
    {
        var admin = Http(_fx, await UserAsync(_fx, admin: true));
        return await GetJsonAsync(admin, $"/projects/{projectId}/build-evaluation");
    }

    [SkippableFact]
    public async Task A_usage_only_post_for_a_newer_commit_does_not_become_the_latest_build()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        await PostSbomAsync(c, c.ShaA);   // real evidence for commit A
        await Task.Delay(20);             // B is strictly newer
        var usageBuild = await PostUsageAsync(c, c.ShaB);

        // The gate (the CLI gate and the dashboard share it) still judges A.
        var eval = await EvaluateAsync(c.Project.ProjectId);
        Assert.Equal(c.ShaA, eval.GetProperty("current").GetProperty("commitSha").GetString());

        Guid buildA;
        DateTimeOffset builtA;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var a = await db.ComponentVersions.AsNoTracking().SingleAsync(v => v.ProjectId == c.Project.ProjectId && v.CommitSha == c.ShaA);
            (buildA, builtA) = (a.Id, a.CreatedAt);
            Assert.NotEqual(buildA, usageBuild);

            // The usage is stored, on a build of commit B.
            var stored = await db.ScanUsageObservations.AsNoTracking().SingleAsync(u => u.ComponentVersionId == usageBuild);
            Assert.Equal(120_000, stored.InputTokens);
            Assert.Equal(c.ShaB, await db.ComponentVersions.Where(v => v.Id == usageBuild).Select(v => v.CommitSha).SingleAsync());

            // Telemetry does not earn a score snapshot either: a trend point for B would read as a measured build.
            Assert.False(await db.ScoreSnapshots.AnyAsync(x => x.ProjectId == c.Project.ProjectId && x.CommitSha == c.ShaB));
        }

        using (var scope = _fx.Scope())
        {
            // The hub (and with it the badge and the public report) heads on A.
            var hub = await scope.ServiceProvider.GetRequiredService<ProjectHubQuery>().LoadAsync(c.Project, commitSha: null);
            Assert.NotNull(hub);
            Assert.Equal(c.ShaA, hub!.CommitSha);
            Assert.DoesNotContain(hub.History, h => h.CommitSha == c.ShaB);

            // The portfolio's latest build is A's.
            var row = (await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(VisibleSet.Everything))
                .Single(r => r.ProjectId == c.Project.ProjectId);
            Assert.Equal(builtA, row.LastBuild);

            // The commit history behind every trend does not list B as a build.
            var trend = await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(c.Project.ProjectId);
            Assert.DoesNotContain(trend.Points, p => p.CommitSha == c.ShaB);

            // And the Costs page still prices the usage.
            var cost = await scope.ServiceProvider.GetRequiredService<ScanCostQuery>().ForProjectAsync(c.Project.ProjectId);
            Assert.NotNull(cost);
            Assert.Equal(1, cost!.Observations);
            Assert.Equal(120_000, cost.InputTokens);
        }
    }

    [SkippableFact]
    public async Task Usage_for_a_commit_that_already_has_evidence_attaches_to_that_build()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        await PostSbomAsync(c, c.ShaA);
        var usageBuild = await PostUsageAsync(c, c.ShaA);

        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var build = await db.ComponentVersions.AsNoTracking().SingleAsync(v => v.ProjectId == c.Project.ProjectId);
            Assert.Equal(build.Id, usageBuild);
            Assert.False(build.TelemetryOnly);   // usage landing on it does not demote it
            Assert.Equal(1, await db.ScanUsageObservations.CountAsync(u => u.ComponentVersionId == build.Id));
        }

        var eval = await EvaluateAsync(c.Project.ProjectId);
        Assert.Equal(c.ShaA, eval.GetProperty("current").GetProperty("commitSha").GetString());
    }

    [SkippableFact]
    public async Task Evidence_arriving_after_the_usage_promotes_the_same_build()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        await PostSbomAsync(c, c.ShaA);
        await Task.Delay(20);
        var usageBuild = await PostUsageAsync(c, c.ShaB);   // usage first for B…
        Assert.Equal(c.ShaA, (await EvaluateAsync(c.Project.ProjectId)).GetProperty("current").GetProperty("commitSha").GetString());

        await PostSbomAsync(c, c.ShaB);                     // …then B's real evidence
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var b = await db.ComponentVersions.AsNoTracking().SingleAsync(v => v.ProjectId == c.Project.ProjectId && v.CommitSha == c.ShaB);
            Assert.Equal(usageBuild, b.Id);   // one build for B, not two
            Assert.False(b.TelemetryOnly);
            Assert.Equal(1, await db.ScanUsageObservations.CountAsync(u => u.ComponentVersionId == b.Id));
        }
        Assert.Equal(c.ShaB, (await EvaluateAsync(c.Project.ProjectId)).GetProperty("current").GetProperty("commitSha").GetString());
    }

    [SkippableFact]
    public async Task A_project_with_only_usage_has_no_build_to_evaluate_but_its_cost_is_shown()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        await PostUsageAsync(c, c.ShaB);

        using var scope = _fx.Scope();
        Assert.Null(await scope.ServiceProvider.GetRequiredService<ProjectHubQuery>().LoadAsync(c.Project, commitSha: null));
        var row = (await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(VisibleSet.Everything))
            .Single(r => r.ProjectId == c.Project.ProjectId);
        Assert.Null(row.LastBuild);
        Assert.Null(row.Score);
        var cost = await scope.ServiceProvider.GetRequiredService<ScanCostQuery>().ForProjectAsync(c.Project.ProjectId);
        Assert.Equal(1, cost!.Observations);
    }

    [SkippableFact]
    public async Task Latest_per_flavor_views_skip_a_usage_only_build()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        // A has an open finding; B (newer, same flavor) is usage only.
        await PostSbomAsync(c, c.ShaA);
        Guid buildA;
        using (var scope = _fx.Scope())
            buildA = await _fx.Db(scope).ComponentVersions.Where(v => v.ProjectId == c.Project.ProjectId).Select(v => v.Id).SingleAsync();
        await AddFindingsAsync(_fx, NewFinding(buildA, ScannerKind.OpenGrep, Severity.High, "t299-rule"));
        await Task.Delay(20);
        await PostUsageAsync(c, c.ShaB);

        var admin = Http(_fx, await UserAsync(_fx, admin: true));
        var agg = await GetJsonAsync(admin, $"/aggregates?projectId={c.Project.ProjectId}&latest=true");
        Assert.Equal(1, agg.GetProperty("findings").GetProperty("counts").GetProperty("high").GetInt32());
    }
}
