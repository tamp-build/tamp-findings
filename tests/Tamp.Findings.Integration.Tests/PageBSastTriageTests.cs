using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using CategoryPage = Tamp.Findings.Web.Components.Pages.CategoryDetail;

namespace Tamp.Findings.Integration.Tests;

/// <summary>TFND-277: the SAST pages' expandable triage rows, rendered.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBSastTriageTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private static Dictionary<string, object?> Cat(PageBWorld w, string project, string sha, string key = "sastSevere") =>
        new() { ["Client"] = w.Client, ["Project"] = project, ["Sha"] = sha, ["Key"] = key };

    private static async Task<Guid> FindingIdAsync(PageBWorld w, Guid projectId, string title)
    {
        using var scope = w.Host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
        return await db.Findings.AsNoTracking()
            .Where(f => f.ComponentVersion!.ProjectId == projectId && f.Title == title)
            .Select(f => f.Id).SingleAsync();
    }

    [SkippableFact]
    public async Task A_false_positive_moves_the_row_under_dismissed_and_the_link_is_kept_in_the_url()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, pid, sha) = await w.NewBuiltProjectAsync("sasttri");
        var id = await FindingIdAsync(w, pid, "Hard-coded credential");

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat(w, name, sha));
        // The seeded build already holds one Accepted (dismissed) finding in this category.
        Assert.Contains("Dismissed (1)", page.Text);

        Assert.True(await page.ClickWhereAsync(e => e.Name == "tr" && e.Text.Contains("Hard-coded credential", StringComparison.Ordinal)));
        Assert.Contains("rules.sonarsource.com", string.Join(" ", page.Elements.Select(e => e.Attrs.GetValueOrDefault("href")?.ToString())));
        Assert.Contains($"finding={id}", string.Join(" ", page.Elements.Select(e => e.Attrs.GetValueOrDefault("href")?.ToString())));

        Assert.True(await page.ClickAsync("False positive"));
        Assert.Contains("Editing the flagged code makes it a new finding", page.Text);
        Assert.True(await page.TypeLabelAsync("Reason", "test credential in a fixture"));
        Assert.True(await page.ClickAsync("False positive"));
        Assert.Empty(page.Errors);

        Assert.Contains("Dismissed (2)", page.Text);
        Assert.Contains("test credential in a fixture", page.Text);
        Assert.Contains("False positive", page.Text);

        using var scope = w.Host.Services.CreateScope();
        var t = await scope.ServiceProvider.GetRequiredService<FindingsDbContext>().FindingTriages.AsNoTracking()
            .SingleAsync(x => x.ProjectId == pid);
        Assert.Equal(TriageState.FalsePositive, t.State);
        Assert.Equal("sastSevere", t.Category);
    }

    [SkippableFact]
    public async Task A_link_with_a_finding_id_opens_that_row()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, pid, sha) = await w.NewBuiltProjectAsync("sastlink");
        var id = await FindingIdAsync(w, pid, "SQL injection in user lookup");

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat(w, name, sha), path: $"/?finding={id}");
        Assert.Empty(page.Errors);
        Assert.Contains("First seen", page.Text);
        Assert.Contains("Nobody has judged it yet", page.Text);
        Assert.Contains("select * from u where id=", page.Text);   // its code, opened without a click

        // An id this page cannot place says so rather than opening nothing silently.
        await using var miss = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat(w, name, sha), path: $"/?finding={Guid.NewGuid()}");
        Assert.Contains("linked finding is not in this build", miss.Text);
    }
}
