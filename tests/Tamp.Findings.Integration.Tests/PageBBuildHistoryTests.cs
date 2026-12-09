using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.BuildRuns;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using BuildsPage = Tamp.Findings.Web.Components.Pages.Builds;
using HubPage = Tamp.Findings.Web.Components.Pages.ProjectHub;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-292 on the page: the build history (one row per commit, its runs underneath, the duration trend,
/// the slowest targets) and the hub's build-runs card that leads to it.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBBuildHistoryTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    /// <summary>
    /// Five runs of the project's commit across two flavor builds: Ci succeeded twice, failed once and was
    /// cut short once (the newest); a Dogfood invocation succeeded once.
    /// </summary>
    private const string CiRun = "https://github.com/tamp-build/tamp-syft/actions/runs/48395281130";

    private static async Task SeedRunsAsync(PageBWorld w, Guid projectId, string sha)
    {
        using var scope = w.Host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
        var net = db.ComponentVersions.Single(c => c.ProjectId == projectId);
        net.Flavor = "net10";
        var web = new ComponentVersion { ProjectId = projectId, VersionString = "2.0.0", CommitSha = sha, BranchName = "main", Flavor = "web", CreatedAt = net.CreatedAt.AddMinutes(1) };
        db.ComponentVersions.Add(web);
        var t0 = DateTimeOffset.UtcNow.AddHours(-6);

        BuildRun Run(Guid cv, string id, string status, int hour, double? ms, string invocation, params BuildRunTarget[] targets)
        {
            for (var i = 0; i < targets.Length; i++) targets[i].Order = i;
            return new BuildRun
            {
                ComponentVersionId = cv, RunId = id, TampBuildId = "b-" + id, SchemaVersion = "1.0", Status = status,
                StartedAt = t0.AddHours(hour), DurationMs = ms, ExitCode = status == BuildRunStatus.Failed ? 1 : null,
                RequestedTargets = [invocation], TargetsTotal = targets.Length,
                Succeeded = targets.Count(t => t.Status == TargetStatus.Success),
                Failed = targets.Count(t => t.Status == TargetStatus.Failure),
                NotRun = targets.Count(t => t.Status == TargetStatus.NotRun),
                Targets = targets,
            };
        }
        BuildRunTarget T(string name, string status, double? ms, string? reason = null) =>
            new() { Name = name, Status = status, DurationMs = ms, Reason = reason };

        var failed = Run(web.Id, "r3", BuildRunStatus.Failed, 3, 31_000, "Ci",
            T("Compile", TargetStatus.Failure, 30_000, "exit 1"), T("Test", TargetStatus.NotRun, null, "build already failed"));
        failed.FirstFailedTarget = "Compile";
        failed.CiRunUrl = CiRun;   // TFND-297: the only run linked to its CI run
        db.BuildRuns.AddRange(
            Run(net.Id, "r1", BuildRunStatus.Succeeded, 0, 62_000, "Ci", T("Compile", TargetStatus.Success, 60_000), T("Test", TargetStatus.Success, 2_000)),
            Run(net.Id, "r2", BuildRunStatus.Succeeded, 1, 64_000, "Ci", T("Compile", TargetStatus.Success, 61_000), T("Test", TargetStatus.Success, 3_000)),
            Run(net.Id, "d1", BuildRunStatus.Succeeded, 2, 90_000, "Dogfood", T("Dogfood", TargetStatus.Success, 90_000)),
            failed,
            Run(web.Id, "r4", BuildRunStatus.Incomplete, 4, null, "Ci", T("Compile", TargetStatus.Success, 59_000), T("Test", TargetStatus.Incomplete, null)));
        await db.SaveChangesAsync();
    }

    [SkippableFact]
    public async Task The_history_shows_each_commit_with_its_runs_the_trend_and_the_slowest_targets()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, id, sha) = await w.NewCleanProjectAsync("bhist");
        await SeedRunsAsync(w, id, sha);

        await using var page = await PageBRenderHost.RenderAsync<BuildsPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name });
        Assert.True(await page.WaitForAsync("Runs by commit"), page.Text);
        Assert.Empty(page.Errors);

        // The commit's row reads its newest run — cut short, so incomplete, never a pass.
        Assert.Contains("ran 5×", page.Text);
        Assert.Contains("1 failed, 1 incomplete", page.Text);
        Assert.Contains("Incomplete", page.Text);
        Assert.Contains("Test never finished", page.Text);
        Assert.DoesNotContain("Compile failed: exit 1", page.Text);   // the older failure is one click away

        // Stats strip, slowest targets.
        Assert.Contains("Slowest targets", page.Text);
        Assert.Contains("Dogfood", page.Text);
        Assert.Contains("too few runs", page.Text);

        // Opens on the most-run invocation: Ci's two successful runs are the line.
        Assert.Contains("2 runs ·", page.Text);
        Assert.True(await page.ClickAsync("All runs"));
        Assert.Contains("3 runs ·", page.Text);
        Assert.Contains("2 not plotted", page.Text);

        // Every run of the commit, under it.
        Assert.True(await page.ClickAsync(sha[..7]));
        Assert.Contains("5 runs of this commit", page.Text);
        Assert.Contains("Compile failed: exit 1", page.Text);
        Assert.Contains("exit 1", page.Text);
        Assert.Contains("web", page.Text);
        Assert.Contains("1 ✕ · 1 not run", page.Text);
        // TFND-297: the run that carried a CI URL links to it, in a new tab with no opener; the rest have no link.
        var ci = Assert.Single(page.Elements, e => e.Name == "a" && e.Text.Contains("CI run", StringComparison.Ordinal));
        Assert.Equal(CiRun, ci.Attr("href"));
        Assert.Equal("_blank", ci.Attr("target"));
        Assert.Equal("noopener noreferrer", ci.Attr("rel"));
        // And closes again.
        Assert.True(await page.ClickAsync(sha[..7]));
        Assert.DoesNotContain("5 runs of this commit", page.Text);
        Assert.Empty(page.Errors);

        var (status, html) = await w.GetAsync($"/c/{w.Client}/p/{name}/builds");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Contains("Runs by commit", html);
    }

    [SkippableFact]
    public async Task A_project_with_no_runs_says_nobody_reported_rather_than_passing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, _, sha) = await w.NewCleanProjectAsync("bnone");

        await using var page = await PageBRenderHost.RenderAsync<BuildsPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name });
        Assert.True(await page.WaitForAsync("No tamp build run has been recorded"), page.Text);
        Assert.Contains("not a passing build", page.Text);
        Assert.DoesNotContain("Runs by commit", page.Text);

        await using var hub = await PageBRenderHost.RenderAsync<HubPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha });
        Assert.True(await hub.WaitForAsync("No tamp build run was recorded for"), hub.Text);
        Assert.Contains("Build history →", hub.Text);
        Assert.Empty(hub.Errors);

        await using var missing = await PageBRenderHost.RenderAsync<BuildsPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = "no-such-project" });
        Assert.True(await missing.WaitForAsync("No project"), missing.Text);
    }

    [SkippableFact]
    public async Task The_hub_card_reads_this_commits_latest_run_and_its_duration_trend()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, id, sha) = await w.NewCleanProjectAsync("bhub");
        await SeedRunsAsync(w, id, sha);

        await using var hub = await PageBRenderHost.RenderAsync<HubPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = "latest" });
        Assert.True(await hub.WaitForAsync("Build runs"), hub.Text);
        Assert.True(await hub.WaitForAsync("ran 5×"), hub.Text);
        Assert.Contains("Test never finished", hub.Text);
        Assert.Contains("3 runs ·", hub.Text);
        Assert.Empty(hub.Errors);
    }

    [SkippableFact]
    public async Task A_target_that_got_slower_is_called_out_and_an_unknown_status_is_counted_not_passed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, id, sha) = await w.NewCleanProjectAsync("bslow");
        var prSha = (sha[..8] + new string('f', 40))[..40];
        using (var scope = w.Host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
            var cv = db.ComponentVersions.Single(c => c.ProjectId == id);
            var t0 = DateTimeOffset.UtcNow.AddDays(-3);
            for (var i = 0; i < 6; i++)
            {
                var at = t0.AddHours(i);
                db.BuildRuns.Add(new BuildRun
                {
                    ComponentVersionId = cv.Id, RunId = $"s{i}", TampBuildId = $"b{i}", SchemaVersion = "1.0", Status = BuildRunStatus.Succeeded,
                    StartedAt = at, DurationMs = i < 3 ? 12_000 : 25_000, RequestedTargets = ["Ci"], TargetsTotal = 1, Succeeded = 1,
                    Targets = [new BuildRunTarget { Name = "Compile", Status = TargetStatus.Success, StartedAt = at, DurationMs = i < 3 ? 10_000 : 20_000 }],
                });
            }
            db.BuildRuns.Add(new BuildRun
            {
                ComponentVersionId = cv.Id, RunId = "odd", TampBuildId = "bo", SchemaVersion = "1.0", Status = "exploded",
                StartedAt = t0.AddHours(10), RequestedTargets = ["Ci"],
            });
            // A pull-request build of another commit: the hub can show it, but it is not canonical history.
            db.ComponentVersions.Add(new ComponentVersion
            {
                ProjectId = id, VersionString = "2.0.1", CommitSha = prSha, BranchName = "feature", PullRequestRef = "refs/pull/9/merge",
                CreatedAt = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        await using var page = await PageBRenderHost.RenderAsync<BuildsPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name });
        Assert.True(await page.WaitForAsync("Getting slower"), page.Text);
        var callout = page.Text[page.Text.IndexOf("Getting slower", StringComparison.Ordinal)..];
        Assert.StartsWith("Getting slower Compile 10 s → 20 s", callout);
        Assert.Contains("100%", callout[..60]);
        Assert.Contains("▲ 10 s → 20 s", page.Text);
        Assert.Contains("Other status", page.Text);
        Assert.Contains("Status \"exploded\" — not a success", page.Text);
        Assert.Contains("▲ slower", page.Text);   // the duration trend's own earlier → later
        Assert.Empty(page.Errors);

        await using var hub = await PageBRenderHost.RenderAsync<HubPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = prSha[..12] });
        Assert.True(await hub.WaitForAsync("is not in the canonical history"), hub.Text);
        Assert.Empty(hub.Errors);
    }
}
