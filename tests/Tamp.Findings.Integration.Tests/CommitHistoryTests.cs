using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-271: history tables list COMMITS over a TIME WINDOW. The defect they
/// replace: one row per build, so a commit posted as four flavors appeared four
/// times (three as false "no scan" rows) and a 12-row cap reached back three
/// commits.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class CommitHistoryTests
{
    private readonly DatabaseFixture _fx;
    public CommitHistoryTests(DatabaseFixture fx) => _fx = fx;

    private sealed record World(Guid ProjectId, string Recent, string Older, string Ancient, Guid RecentNet10);

    private async Task<World> SeedAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var client = new Client { Name = $"ch-client-{s}" };
        var project = new Project { ClientId = client.Id, Name = $"ch-project-{s}" };
        db.Clients.Add(client);
        db.Projects.Add(project);

        var now = DateTimeOffset.UtcNow;
        string recent = $"{s}r1", older = $"{s}o1", ancient = $"{s}a1";
        ComponentVersion Cv(string sha, string? flavor, DateTimeOffset at, string? branch = "main", string? pr = null) =>
            new() { ProjectId = project.Id, VersionString = "1.0.0", CommitSha = sha, Flavor = flavor, BranchName = branch, PullRequestRef = pr, CreatedAt = at };

        // The recent commit, posted as four flavors like tamp-findings does.
        var net10 = Cv(recent, "net10", now.AddHours(-2));
        db.ComponentVersions.AddRange(net10, Cv(recent, "web", now.AddHours(-2).AddMinutes(1)),
            Cv(recent, "deployed", now.AddHours(-1)), Cv(recent, null, now.AddHours(-2).AddMinutes(2)));
        // An older commit inside the window, two flavors.
        db.ComponentVersions.AddRange(Cv(older, "net10", now.AddDays(-30)), Cv(older, "web", now.AddDays(-30)));
        // A commit first ingested outside the window that got another flavor inside it: still outside.
        db.ComponentVersions.AddRange(Cv(ancient, "net10", now.AddDays(-200)), Cv(ancient, "web", now.AddDays(-1)));
        // Pull-request and feature-branch builds never enter main's history.
        db.ComponentVersions.AddRange(Cv($"{s}pr", "net10", now.AddHours(-3), branch: "feature/x", pr: "refs/pull/9/merge"),
            Cv($"{s}fb", "net10", now.AddHours(-3), branch: "feature/y"));

        // One SCA receipt on the recent commit's net10 build only.
        db.ScanRunReceipts.Add(new ScanRunReceipt
        {
            ComponentVersionId = net10.Id, Scanner = ScannerKind.OsvScanner, ToolName = "osv-scanner", ToolVersion = "2.0.0",
            Status = ScanRunStatus.Succeeded, StartedAt = now.AddHours(-2), CompletedAt = now.AddHours(-2),
        });
        await db.SaveChangesAsync();
        return new World(project.Id, recent, older, ancient, net10.Id);
    }

    [SkippableFact]
    public async Task Commits_not_builds_canonical_only_inside_the_window_newest_first()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();

        var window = await CommitHistory.CanonicalCommitsAsync(_fx.Db(scope), w.ProjectId);

        Assert.Equal([w.Recent, w.Older], window.Commits.Select(c => c.CommitSha));
        Assert.Equal(4, window.Commits[0].ComponentVersionIds.Count);
        Assert.False(window.Truncated);
        // Dated by the FIRST build of the commit, not the last.
        Assert.True(window.Commits[0].BuiltAt < DateTimeOffset.UtcNow.AddMinutes(-110));
    }

    [SkippableFact]
    public async Task A_wider_window_reaches_further_back()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();

        var window = await CommitHistory.CanonicalCommitsAsync(_fx.Db(scope), w.ProjectId, DateTimeOffset.UtcNow.AddDays(-365));

        Assert.Equal([w.Recent, w.Older, w.Ancient], window.Commits.Select(c => c.CommitSha));
    }

    [SkippableFact]
    public async Task A_commit_scanned_on_one_flavor_is_one_scanned_row()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var q = scope.ServiceProvider.GetRequiredService<CategoryFindingsQuery>();

        var page = await q.CveScanHistoryAsync(w.ProjectId);

        Assert.Equal(2, page.Rows.Count);
        var recent = page.Rows[0];
        Assert.Equal(w.Recent, recent.CommitSha);
        Assert.True(recent.Scanned);
        Assert.Equal("osv-scanner", recent.ScannerTool);
        // The older commit genuinely had no SCA scan — that stays visible.
        Assert.False(page.Rows[1].Scanned);
    }
}
