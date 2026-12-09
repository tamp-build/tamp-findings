using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-269 / TFND-280: every trend is one point per canonical COMMIT over a TIME window,
/// dated, with coverage summed the way the score reads it and scores taken from (or
/// backfilled into) current-policy snapshots.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class ProjectTrendQueryTests
{
    private readonly DatabaseFixture _fx;
    public ProjectTrendQueryTests(DatabaseFixture fx) => _fx = fx;

    private async Task<(Guid ProjectId, string[] Shas)> SeedAsync(int commits, bool coverage = false)
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var client = new Client { Name = $"pt-{s}" };
        var project = new Project { ClientId = client.Id, Name = $"ptp-{s}" };
        db.Clients.Add(client);
        db.Projects.Add(project);
        var now = DateTimeOffset.UtcNow;
        var shas = new string[commits];
        for (var i = 0; i < commits; i++)
        {
            shas[i] = $"{s}c{i:D3}";
            var at = now.AddDays(-(commits - i));   // oldest first
            // Two flavors per commit, like tamp-findings posts: still ONE point.
            var net10 = new ComponentVersion { ProjectId = project.Id, VersionString = "1", CommitSha = shas[i], Flavor = "net10", BranchName = "main", CreatedAt = at };
            var web = new ComponentVersion { ProjectId = project.Id, VersionString = "1", CommitSha = shas[i], Flavor = "web", BranchName = "main", CreatedAt = at.AddMinutes(1) };
            db.ComponentVersions.AddRange(net10, web);
            if (coverage)
            {
                // 60/100 + 20/100 lines → 40%; branches 3/4 on one, none on the other → 75%.
                db.CoverageReports.AddRange(
                    new CoverageReport { ComponentVersionId = net10.Id, ToolName = "Coverlet", CoveredSequences = 60, TotalSequences = 100, CoveredBranches = 3, TotalBranches = 4 },
                    new CoverageReport { ComponentVersionId = web.Id, ToolName = "Coverlet", CoveredSequences = 20, TotalSequences = 100 });
            }
        }
        // A pull-request build and a feature-branch build never enter main's trend.
        db.ComponentVersions.Add(new ComponentVersion { ProjectId = project.Id, VersionString = "1", CommitSha = $"{s}pr", BranchName = "feature/x", PullRequestRef = "refs/pull/1/merge", CreatedAt = now });
        db.ComponentVersions.Add(new ComponentVersion { ProjectId = project.Id, VersionString = "1", CommitSha = $"{s}fb", BranchName = "feature/y", CreatedAt = now });
        // Outside the 90-day window.
        db.ComponentVersions.Add(new ComponentVersion { ProjectId = project.Id, VersionString = "1", CommitSha = $"{s}old", BranchName = "main", CreatedAt = now.AddDays(-200) });
        await db.SaveChangesAsync();
        return (project.Id, shas);
    }

    [SkippableFact]
    public async Task One_dated_point_per_canonical_commit_oldest_first_with_coverage_summed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (projectId, shas) = await SeedAsync(3, coverage: true);

        using var scope = _fx.Scope();
        var trend = await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(projectId);

        Assert.Equal(shas, trend.Points.Select(p => p.CommitSha));
        Assert.True(trend.Points.Zip(trend.Points.Skip(1)).All(x => x.First.BuiltAt < x.Second.BuiltAt));
        Assert.All(trend.Points, p => Assert.Equal(40, p.LinePercent!.Value, 6));
        Assert.All(trend.Points, p => Assert.Equal(75, p.BranchPercent!.Value, 6));
        Assert.All(trend.Points, p => Assert.NotNull(p.Score));   // backfilled: three is inside the budget
        Assert.Equal(0, trend.Unscored);
        Assert.False(trend.Truncated);
    }

    [SkippableFact]
    public async Task No_coverage_is_absent_not_zero()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (projectId, _) = await SeedAsync(2);

        using var scope = _fx.Scope();
        var trend = await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(projectId);

        Assert.Equal(2, trend.Points.Count);
        Assert.All(trend.Points, p => Assert.Null(p.LinePercent));
        Assert.All(trend.Points, p => Assert.Null(p.BranchPercent));
    }

    [SkippableFact]
    public async Task Missing_snapshots_are_backfilled_newest_first_within_a_budget_and_kept()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var n = ProjectTrendQuery.BackfillBudget + 3;
        var (projectId, shas) = await SeedAsync(n);

        using (var scope = _fx.Scope())
        {
            var trend = await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(projectId);
            Assert.Equal(n, trend.Points.Count);
            Assert.Equal(3, trend.Unscored);
            // The newest commits are the ones scored; the three oldest wait for the next load.
            Assert.All(trend.Points.Take(3), p => Assert.Null(p.Score));
            Assert.All(trend.Points.Skip(3), p => Assert.NotNull(p.Score));
            Assert.All(trend.Points.Skip(3), p => Assert.NotNull(p.Breakdown));
        }

        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            Assert.Equal(ProjectTrendQuery.BackfillBudget, await db.ScoreSnapshots.CountAsync(x => x.ProjectId == projectId));

            var again = await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(projectId);
            Assert.Equal(0, again.Unscored);
            Assert.Equal(n, await db.ScoreSnapshots.CountAsync(x => x.ProjectId == projectId));
            Assert.Equal(shas, again.Points.Select(p => p.CommitSha));
        }
    }

    [SkippableFact]
    public async Task Concurrent_viewers_backfill_one_snapshot_per_commit_without_failing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (projectId, shas) = await SeedAsync(4);

        // Several viewers open the hub at once, all finding no snapshots, all inserting — plus an
        // ingest re-recording one of the same commits. The unique (project, commit) index
        // must turn the losers into updates, not errors or duplicates.
        async Task<ProjectTrend> View()
        {
            using var scope = _fx.Scope();
            return await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(projectId);
        }
        async Task Ingest()
        {
            using var scope = _fx.Scope();
            await scope.ServiceProvider.GetRequiredService<ScoreSnapshotService>().RecordForCommitAsync(projectId, shas[^1]);
        }
        var views = Enumerable.Range(0, 4).Select(_ => View()).ToArray();
        await Task.WhenAll(views.Cast<Task>().Append(Ingest()));

        using (var scope = _fx.Scope())
        {
            var rows = await _fx.Db(scope).ScoreSnapshots.Where(x => x.ProjectId == projectId).Select(x => x.CommitSha).ToListAsync();
            Assert.Equal(shas.Order(), rows.Order());   // exactly one per commit
        }
        // Whichever viewer lost a race still drew the point on a later load at worst; none threw.
        var again = await View();
        Assert.All(again.Points, p => Assert.NotNull(p.Score));
    }

    [SkippableFact]
    public async Task A_lone_commit_is_not_worth_a_live_score()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (projectId, _) = await SeedAsync(1);

        using var scope = _fx.Scope();
        var trend = await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(projectId);

        // The portfolio asks this of every project; one point is not a trend.
        Assert.Single(trend.Points);
        Assert.Null(trend.Points[0].Score);
        Assert.False(await _fx.Db(scope).ScoreSnapshots.AnyAsync(x => x.ProjectId == projectId));
    }

    [SkippableFact]
    public async Task A_snapshot_under_another_policy_is_rescored_not_reused()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (projectId, shas) = await SeedAsync(2);
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.ScoreSnapshots.Add(new ScoreSnapshot
            {
                ProjectId = projectId, CommitSha = shas[0], Score = 999, PolicyName = "Some Other Policy",
                BuiltAt = DateTimeOffset.UtcNow, ComputedAt = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();
        }

        using (var scope = _fx.Scope())
        {
            var trend = await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>().LoadAsync(projectId);
            Assert.DoesNotContain(999d, trend.Points.Select(p => p.Score));
            Assert.All(trend.Points, p => Assert.NotNull(p.Score));
        }
    }
}
