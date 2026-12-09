using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.BuildRuns;
using Tamp.Findings.Domain.Entities;
using static Tamp.Findings.Integration.Tests.ApiAHarness;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-292: the read side of tamp build runs — one row per commit with every run of it, failures that name
/// their target, incomplete runs that never read as success, and per-target timings over the window.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class BuildRunHistoryTests
{
    private readonly DatabaseFixture _fx;
    public BuildRunHistoryTests(DatabaseFixture fx) => _fx = fx;

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private sealed record Seeded(Guid ProjectId, string ShaA, string ShaB, Guid NetA, Guid WebA, Guid CvB);

    /// <summary>
    /// Commit A: two flavor builds (net10, web) and a PR build; commit B: one build, no runs; commit Old:
    /// outside the 90-day window. Runs are added per test.
    /// </summary>
    private async Task<Seeded> SeedAsync(Action<Seeded, List<BuildRun>> runs)
    {
        var s = Sfx();
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var client = new Client { Name = $"brh-c-{s}" };
        var project = new Project { ClientId = client.Id, Name = $"brh-p-{s}" };
        string Sha(char c) => (s + new string(c, 32))[..40];
        var shaA = Sha('a'); var shaB = Sha('b'); var shaOld = Sha('c');
        ComponentVersion Cv(string sha, string? flavor, DateTimeOffset at, string? pr = null) => new()
        {
            ProjectId = project.Id, VersionString = "1.0.0", CommitSha = sha, BranchName = "main", Flavor = flavor,
            CreatedAt = at, PullRequestRef = pr,
        };
        var netA = Cv(shaA, "net10", Now.AddDays(-10));
        var webA = Cv(shaA, "web", Now.AddDays(-10).AddMinutes(1));
        var prA = Cv(shaA, null, Now.AddDays(-10), pr: "refs/pull/7/merge");
        var cvB = Cv(shaB, null, Now.AddDays(-2));
        var old = Cv(shaOld, null, Now.AddDays(-200));
        db.Clients.Add(client); db.Projects.Add(project);
        db.ComponentVersions.AddRange(netA, webA, prA, cvB, old);

        var seeded = new Seeded(project.Id, shaA, shaB, netA.Id, webA.Id, cvB.Id);
        var list = new List<BuildRun>
        {
            // Never in the history: a PR build's run and a run of a commit outside the window.
            Run(prA.Id, "pr", BuildRunStatus.Succeeded, Now.AddDays(-9), 1000),
            Run(old.Id, "old", BuildRunStatus.Succeeded, Now.AddDays(-199), 1000),
        };
        runs(seeded, list);
        db.BuildRuns.AddRange(list);
        await db.SaveChangesAsync();
        return seeded;
    }

    private static BuildRun Run(Guid cv, string runId, string status, DateTimeOffset at, double? ms, params BuildRunTarget[] targets)
    {
        var order = 0;
        foreach (var t in targets) t.Order = order++;
        return new BuildRun
        {
            ComponentVersionId = cv, RunId = runId, TampBuildId = "b-" + runId, SchemaVersion = "1.0", Status = status,
            StartedAt = at, FinishedAt = ms is null ? null : at.AddMilliseconds(ms.Value), DurationMs = ms,
            ExitCode = status == BuildRunStatus.Failed ? 1 : status == BuildRunStatus.Succeeded ? 0 : null,
            RequestedTargets = ["Ci"], TargetsTotal = targets.Length,
            Succeeded = targets.Count(t => t.Status == TargetStatus.Success),
            Failed = targets.Count(t => t.Status == TargetStatus.Failure),
            NotRun = targets.Count(t => t.Status == TargetStatus.NotRun),
            Targets = targets,
        };
    }

    private static BuildRunTarget T(string name, string status, double? ms, string? reason = null, DateTimeOffset? at = null) =>
        new() { Name = name, Status = status, DurationMs = ms, Reason = reason, StartedAt = at };

    private async Task<BuildRunHistory> LoadAsync(Guid projectId, bool timings = true)
    {
        using var scope = _fx.Scope();
        return await scope.ServiceProvider.GetRequiredService<BuildRunQuery>().HistoryAsync(projectId, includeTargetTimings: timings);
    }

    [SkippableFact]
    public async Task A_commit_is_one_row_with_every_run_of_every_flavor_newest_first()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = await SeedAsync((x, runs) =>
        {
            runs.Add(Run(x.NetA, "r1", BuildRunStatus.Succeeded, Now.AddDays(-10), 60_000, T("Compile", TargetStatus.Success, 50_000)));
            runs.Add(Run(x.WebA, "r2", BuildRunStatus.Failed, Now.AddDays(-9), 30_000,
                T("Compile", TargetStatus.Failure, 30_000, "exit 1"), T("Test", TargetStatus.NotRun, null, "build already failed")));
            runs.Add(Run(x.NetA, "r3", BuildRunStatus.Succeeded, Now.AddDays(-8), 61_000, T("Compile", TargetStatus.Success, 51_000)));
        });

        var h = await LoadAsync(s.ProjectId);

        Assert.Equal([s.ShaB, s.ShaA], h.Commits.Select(c => c.CommitSha));   // newest commit first; Old is outside the window
        var a = h.Commits[1];
        Assert.Equal(["r3", "r2", "r1"], a.Runs.Select(r => r.RunId));        // the PR build's run is not canonical
        Assert.Equal(["net10", "web", "net10"], a.Runs.Select(r => r.Flavor));
        Assert.All(a.Runs, r => Assert.Equal(s.ShaA, r.CommitSha));
        Assert.Equal("r3", a.Latest!.RunId);
        Assert.StartsWith("ran 3×", a.Summary());
        Assert.EndsWith("; 1 failed", a.Summary());

        var b = h.Commits[0];
        Assert.Null(b.Latest);
        Assert.Equal("no build run recorded", b.Summary());

        Assert.True(h.HasRuns);
        Assert.Equal(3, h.Runs.Count);
        Assert.Equal((2, 1, 0, 0, 0), (h.Count(BuildRunStatus.Succeeded), h.Count(BuildRunStatus.Failed),
            h.Count(BuildRunStatus.Incomplete), h.Count(BuildRunStatus.Cancelled), h.Other));
        Assert.Equal(["Ci"], h.Invocations);
        Assert.False(h.Truncated);
    }

    [SkippableFact]
    public async Task A_failed_run_names_its_target_and_reason_and_an_incomplete_run_is_never_success()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = await SeedAsync((x, runs) =>
        {
            var failed = Run(x.NetA, "fail", BuildRunStatus.Failed, Now.AddDays(-9), 30_000,
                T("Compile", TargetStatus.Failure, 30_000, "exit 1"), T("Test", TargetStatus.NotRun, null));
            failed.FirstFailedTarget = "Compile";
            runs.Add(failed);
            // No build.finished: no duration, and the target that was running never ended.
            runs.Add(Run(x.NetA, "cut", BuildRunStatus.Incomplete, Now.AddDays(-8), null,
                T("Compile", TargetStatus.Success, 40_000), T("Test", TargetStatus.Incomplete, null)));
            // Incomplete with nothing but a failure before the cut.
            runs.Add(Run(x.WebA, "cut2", BuildRunStatus.Incomplete, Now.AddDays(-7), null, T("Lint", TargetStatus.Failure, 100, "bad")));
            var cancelled = Run(x.WebA, "stop", BuildRunStatus.Cancelled, Now.AddDays(-6), 5_000, T("Pack", TargetStatus.Cancelled, 1_000));
            cancelled.Reason = "SIGINT";
            runs.Add(cancelled);
            runs.Add(Run(x.CvB, "odd", "exploded", Now.AddDays(-1), 1_000));
        });

        var h = await LoadAsync(s.ProjectId, timings: false);
        var byId = h.Runs.ToDictionary(r => r.RunId);

        Assert.Equal("Compile failed: exit 1", byId["fail"].Explanation);

        var cut = byId["cut"];
        Assert.False(cut.IsSuccess);
        Assert.True(cut.IsIncomplete);
        Assert.Equal("Incomplete", cut.Outcome);
        Assert.Equal("Test", cut.FailedTarget);
        Assert.Contains("No outcome reported", cut.Explanation);
        Assert.Contains("Test never finished", cut.Explanation);

        Assert.Equal("No outcome reported — the run stopped before tamp's build.finished; Lint failed (bad)", byId["cut2"].Explanation);
        Assert.Equal("Cancelled during Pack: SIGINT", byId["stop"].Explanation);

        var odd = byId["odd"];
        Assert.False(odd.IsSuccess);
        Assert.Equal("exploded", odd.Outcome);
        Assert.Equal("Status \"exploded\" — not a success", odd.Explanation);

        Assert.Equal((0, 1, 2, 1, 1), (h.Count(BuildRunStatus.Succeeded), h.Count(BuildRunStatus.Failed),
            h.Count(BuildRunStatus.Incomplete), h.Count(BuildRunStatus.Cancelled), h.Other));
        Assert.Empty(h.Targets);   // timings were not asked for
        Assert.Contains("2 incomplete", h.Commits.Single(c => c.CommitSha == s.ShaA).Summary());
    }

    [SkippableFact]
    public async Task Target_timings_give_median_p90_and_flag_a_target_that_got_slower()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = await SeedAsync((x, runs) =>
        {
            // Eight successful runs: Compile goes 10 s → 20 s across them; Test holds at 5 s.
            for (var i = 0; i < 8; i++)
            {
                var at = Now.AddDays(-9).AddHours(i);
                runs.Add(Run(i % 2 == 0 ? x.NetA : x.WebA, $"ok{i}", BuildRunStatus.Succeeded, at, 30_000,
                    T("Compile", TargetStatus.Success, i < 4 ? 10_000 : 20_000, at: at),
                    T("Test", TargetStatus.Success, 5_000, at: at.AddSeconds(20)),
                    T("Docs", TargetStatus.Skipped, null)));
            }
            // A failing Compile's time-to-fail is not a timing sample; nor is a one-off target enough for a trend.
            runs.Add(Run(x.CvB, "bad", BuildRunStatus.Failed, Now.AddDays(-1), 2_000, T("Compile", TargetStatus.Failure, 900_000)));
            runs.Add(Run(x.CvB, "once", BuildRunStatus.Succeeded, Now.AddDays(-1).AddHours(1), 2_000, T("Publish", TargetStatus.Success, 2_000)));
        });

        var h = await LoadAsync(s.ProjectId);

        Assert.Equal(["Compile", "Test", "Publish"], h.Slowest.Select(t => t.Name));
        var compile = h.Slowest[0];
        Assert.Equal(8, compile.Samples);
        Assert.Equal(15_000, compile.MedianMs);
        Assert.Equal(20_000, compile.P90Ms);
        Assert.Equal(20_000, compile.MaxMs);
        Assert.Equal((10_000d, 20_000d), (compile.EarlierMedianMs!.Value, compile.LaterMedianMs!.Value));
        Assert.True(compile.GettingSlower);
        Assert.Equal(1.0, compile.Change!.Value, 6);

        var test = h.Targets.Single(t => t.Name == "Test");
        Assert.False(test.GettingSlower);
        Assert.Equal(0, test.Change!.Value, 6);

        var publish = h.Targets.Single(t => t.Name == "Publish");
        Assert.Null(publish.EarlierMedianMs);
        Assert.Null(publish.Change);
        Assert.False(publish.GettingSlower);

        Assert.Equal(["Compile"], h.Slowing.Select(t => t.Name));
        Assert.DoesNotContain(h.Targets, t => t.Name == "Docs");   // skipped every time: nothing to time
    }

    [SkippableFact]
    public async Task A_project_with_no_commits_in_the_window_has_an_empty_history()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        Guid id;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var client = new Client { Name = $"brh-e-{Sfx()}" };
            var project = new Project { ClientId = client.Id, Name = "empty" };
            db.Clients.Add(client); db.Projects.Add(project);
            await db.SaveChangesAsync();
            id = project.Id;
        }

        var h = await LoadAsync(id);

        Assert.Empty(h.Commits);
        Assert.False(h.HasRuns);
        Assert.Empty(h.Invocations);
        Assert.Empty(h.Slowest);
    }
}
