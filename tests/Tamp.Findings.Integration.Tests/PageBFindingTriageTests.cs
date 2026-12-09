using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Values;
using CategoryPage = Tamp.Findings.Web.Components.Pages.CategoryDetail;

namespace Tamp.Findings.Integration.Tests;

/// <summary>TFND-278: the secrets page's expandable rows and triage actions, rendered.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBFindingTriageTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private static Dictionary<string, object?> Cat(PageBWorld w, string project, string sha) =>
        new() { ["Client"] = w.Client, ["Project"] = project, ["Sha"] = sha, ["Key"] = "secrets" };

    [SkippableFact]
    public async Task A_row_expands_and_a_false_positive_moves_it_under_dismissed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, pid, sha) = await w.NewBuiltProjectAsync("tri");

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat(w, name, sha));
        Assert.Contains("Counted (2)", page.Text);
        Assert.Contains("Dismissed (0)", page.Text);
        Assert.DoesNotContain("Redacted preview", page.Text);

        Assert.True(await page.ClickWhereAsync(e => e.Name == "tr" && e.Text.Contains("Verified AWS key", StringComparison.Ordinal)));
        Assert.Contains("Redacted preview", page.Text);
        Assert.Contains("raw secret is never stored", page.Text);
        Assert.Contains("Block", page.Text);

        Assert.True(await page.ClickAsync("False positive"));
        Assert.Contains("on every later build", page.Text);
        Assert.True(await page.TypeLabelAsync("Reason", "test fixture, not a real key"));
        Assert.True(await page.ClickAsync("False positive"));
        Assert.Empty(page.Errors);

        Assert.Contains("Counted (1)", page.Text);
        Assert.Contains("Dismissed (1)", page.Text);
        Assert.Contains("test fixture, not a real key", page.Text);

        using var scope = w.Host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
        var t = await db.FindingTriages.AsNoTracking().SingleAsync(x => x.ProjectId == pid);
        Assert.Equal(TriageState.FalsePositive, t.State);
        Assert.Equal(PageBWorld.AdminId, t.SetByUserId);
    }

    [SkippableFact]
    public async Task A_lead_sees_block_disabled_with_the_reason()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, _, sha) = await w.NewBuiltProjectAsync("tril");

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat(w, name, sha), PageBWorld.Lead);
        Assert.True(await page.ClickWhereAsync(e => e.Name == "tr" && e.Text.Contains("Verified AWS key", StringComparison.Ordinal)));
        // Present but not clickable: the button is disabled.
        Assert.Contains("Block", page.Text);
        Assert.False(await page.ClickAsync("Block"));
        Assert.True(await page.ClickAsync("Acknowledge"));
    }
}
