using CategoryPage = Tamp.Findings.Web.Components.Pages.CategoryDetail;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// The coverage page's namespace tree (TFND-279), driven through the interactive host against the
/// seeded Acme report: Acme.Api.Controllers.UserController (6/10), Acme.Api.Services.PaymentService
/// (0/4), Acme.Core.Calc (1/1). The shared "Acme" root is hoisted, so the first level is
/// Acme.Api and Acme.Core.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBCoverageTreeTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;
    private const string ReplaceUrl = "tampFindings.replaceUrl";

    private static Dictionary<string, object?> Coverage(PageBWorld w) =>
        new() { ["Client"] = w.Client, ["Project"] = w.Rich, ["Sha"] = "latest", ["Key"] = "coverage" };

    private static Func<PageBRenderHost.Node, bool> Toggle(string label) =>
        e => e.Name == "button" && e.Attrs.ContainsKey("aria-expanded") && e.Text.Contains(label, StringComparison.Ordinal);

    [SkippableFact]
    public async Task First_render_is_namespaces_only_and_a_click_opens_one()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w, Coverage(w));
        Assert.Empty(page.Errors);
        Assert.Contains("Acme.Api", page.Text);
        Assert.Contains("Acme.Core", page.Text);
        Assert.DoesNotContain("Controllers", page.Text);
        Assert.DoesNotContain("UserController.cs", page.Text);
        // The rollup is the sum of the classes beneath: (6+0)/(10+4), not the mean of 60% and 0%.
        Assert.Contains("42.9%", page.Text);
        Assert.Contains("6 / 14", page.Text);

        Assert.True(await page.ClickWhereAsync(Toggle("Acme.Api")));
        Assert.Contains("Controllers", page.Text);
        Assert.Contains("Services", page.Text);
        Assert.DoesNotContain("UserController.cs", page.Text);   // one level only
        Assert.EndsWith("?open=Acme.Api", Assert.IsType<string>(page.JsCalls(ReplaceUrl)[^1]));

        // Click again: closed, and the URL forgets it.
        Assert.True(await page.ClickWhereAsync(Toggle("Acme.Api")));
        Assert.DoesNotContain("Controllers", page.Text);
        Assert.DoesNotContain("?open", Assert.IsType<string>(page.JsCalls(ReplaceUrl)[^1]));
    }

    [SkippableFact]
    public async Task The_level_buttons_walk_the_whole_tree_down_and_back_up()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w, Coverage(w));

        Assert.True(await page.ClickAsync("Expand one level"));
        Assert.Contains("Controllers", page.Text);
        Assert.Contains("Calc.cs", page.Text);   // Acme.Core holds its file directly
        Assert.DoesNotContain("UserController.cs", page.Text);

        Assert.True(await page.ClickAsync("Expand one level"));
        Assert.Contains("UserController.cs", page.Text);
        Assert.Contains("PaymentService.cs", page.Text);
        // A file leaf opens in the coverage spine's source viewer.
        var link = page.Elements.First(e => e.Name == "a" && e.Text.Contains("UserController.cs", StringComparison.Ordinal));
        Assert.EndsWith("/coverage/" + PageBWorld.FileA, link.Attr("href"));
        Assert.False(await page.ClickAsync("Expand one level"));   // nothing left: disabled

        Assert.True(await page.ClickAsync("Collapse one level"));
        Assert.DoesNotContain("UserController.cs", page.Text);
        Assert.Contains("Controllers", page.Text);

        Assert.True(await page.ClickAsync("Expand one level"));
        Assert.True(await page.ClickAsync("Collapse all"));
        Assert.DoesNotContain("Controllers", page.Text);
        Assert.Empty(page.Errors);
    }

    [SkippableFact]
    public async Task The_open_set_in_the_url_survives_a_reload()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var path = w.Build("latest", "score/coverage") + "?open=Acme.Api,Acme.Api.Services";

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w, Coverage(w), path: path);

        Assert.Empty(page.Errors);
        Assert.Contains("PaymentService.cs", page.Text);
        Assert.DoesNotContain("UserController.cs", page.Text);   // Controllers was not in the link
    }
}
