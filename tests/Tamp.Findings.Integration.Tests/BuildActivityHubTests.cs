using Tamp.Findings.Application.Projects;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Web.Components.Pages;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-268: the hub header's build-activity heatmap counts canonical COMMITS
/// by first ingest — not flavor rows, not PR or feature-branch builds — and
/// renders on both the scanned and the never-scanned hub.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class BuildActivityHubTests
{
    private readonly DatabaseFixture _fx;
    public BuildActivityHubTests(DatabaseFixture fx) => _fx = fx;

    [SkippableFact]
    public async Task The_heatmap_counts_canonical_commits_once_by_first_ingest()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var client = new Client { Name = $"act-client-{s}" };
        var project = new Project { ClientId = client.Id, Name = $"act-project-{s}" };
        db.Clients.Add(client);
        db.Projects.Add(project);

        var now = DateTimeOffset.UtcNow;
        ComponentVersion Cv(string sha, string? flavor, DateTimeOffset at, string? branch = "main", string? pr = null) =>
            new() { ProjectId = project.Id, VersionString = "1.0.0", CommitSha = sha, Flavor = flavor, BranchName = branch, PullRequestRef = pr, CreatedAt = at };

        var recentAt = now.AddHours(-2);
        // Four flavors of one commit are one cell's worth of activity, not four.
        db.ComponentVersions.AddRange(Cv($"{s}r", "net10", recentAt), Cv($"{s}r", "web", recentAt.AddMinutes(1)),
            Cv($"{s}r", "deployed", recentAt.AddMinutes(30)), Cv($"{s}r", null, recentAt.AddMinutes(2)));
        db.ComponentVersions.AddRange(Cv($"{s}o", "net10", now.AddDays(-30)), Cv($"{s}o", "web", now.AddDays(-30)));
        // First ingested before the grid; a later flavor does not re-date it into the grid,
        // but it is still the project's first build.
        var ancientAt = now.AddDays(-400);
        db.ComponentVersions.AddRange(Cv($"{s}a", "net10", ancientAt), Cv($"{s}a", "web", now.AddDays(-1)));
        db.ComponentVersions.AddRange(Cv($"{s}pr", "net10", now.AddHours(-3), branch: "feature/x", pr: "refs/pull/9/merge"),
            Cv($"{s}fb", "net10", now.AddHours(-3), branch: "feature/y"));
        await db.SaveChangesAsync();

        var hub = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions
            .GetRequiredService<ProjectHubQuery>(scope.ServiceProvider);
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var grid = await hub.ActivityAsync(
            new ProjectRef(client.Id, client.Name, project.Id, project.Name, null, null), today);

        Assert.Equal(2, grid.Total);
        Assert.Equal(DateOnly.FromDateTime(ancientAt.UtcDateTime), grid.FirstBuild);
        Assert.DoesNotContain(grid.Cells, c => c.State == BuildActivity.CellState.BeforeFirstBuild);
        var recentDay = DateOnly.FromDateTime(recentAt.UtcDateTime);
        Assert.Equal(1, grid.Cells.Single(c => c.From <= recentDay && recentDay <= c.To).Count);
    }

    [SkippableFact]
    public async Task The_hub_renders_the_heatmap_scanned_or_not()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageAWorld.SeedAsync(_fx);

        await using var h = await PageAHost.ForAsync(_fx, w.Admin, "/c/x/p/y/build/latest");
        var hub = await h.OpenAsync<ProjectHub>(w.Of(w.Project).Concat([("Sha", (object?)"latest")]).ToArray());
        hub.Expect("Builds · 1 cell = 1 week");
        hub.Expect("2 commits built in 1 active week ");

        // Never scanned: still a labelled grid, saying so rather than drawing a quiet year.
        await using var h2 = await PageAHost.ForAsync(_fx, w.Admin, "/c/x/p/y/build/latest");
        var empty = await h2.OpenAsync<ProjectHub>(w.Of(w.EmptyProject).Concat([("Sha", (object?)"latest")]).ToArray());
        empty.Expect("No scan");
        empty.Expect("Builds · 1 cell = 1 week");
        empty.Expect("No builds yet.");
    }
}
