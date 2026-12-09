using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Web.Components.Project;

namespace Tamp.Findings.Api.Tests;

// What the build history page (TFND-292) renders when it cannot reach its data.
//
// This suite runs without Postgres, so every request here IS the database-down
// case. A page that reports whether builds pass must never imply they do when it
// could not look: "unknown" is not "passing", the same rule as the hub's.
public class BuildHistoryRenderTests : IClassFixture<TestApiFactory>
{
    private readonly TestApiFactory _factory;

    public BuildHistoryRenderTests(TestApiFactory factory) => _factory = factory;

    [Fact]
    public async Task An_unreachable_database_says_unavailable_rather_than_rendering_an_empty_history()
    {
        var client = _factory.CreateSignedIn();

        var resp = await client.GetAsync("/c/BrewingCoder/p/tamp/builds");
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync();

        Assert.Contains("Unavailable", body, StringComparison.Ordinal);
        Assert.Contains("unknown, not passing", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Runs by commit", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Succeeded", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_sidebar_offers_build_history_inside_a_project()
    {
        var client = _factory.CreateSignedIn();

        var body = await client.GetStringAsync("/c/BrewingCoder/p/tamp/builds");

        // From the resource catalogue, not the key: a missing resx entry renders "Nav.Builds".
        Assert.Contains("Build history", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Nav.Builds", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/c/BrewingCoder/p/tamp/builds\"", body, StringComparison.Ordinal);
    }

    // TFND-297: each run's link to its CI run. The page itself needs a database to show runs (the
    // integration suite opens one); the link is its own component, rendered here without one.
    private static async Task<string> RenderCiRunLinkAsync(string? url)
    {
        await using var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        await using var renderer = new HtmlRenderer(services, services.GetRequiredService<ILoggerFactory>());
        return await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<CiRunLink>(ParameterView.FromDictionary(
                new Dictionary<string, object?> { ["Url"] = url }))).ToHtmlString());
    }

    [Fact]
    public async Task A_run_with_a_ci_url_links_to_it_in_a_new_tab_without_an_opener()
    {
        const string url = "https://github.com/tamp-build/tamp-syft/actions/runs/48395281130";

        var html = await RenderCiRunLinkAsync(url);

        Assert.Contains($"href=\"{url}\"", html, StringComparison.Ordinal);
        Assert.Contains("target=\"_blank\"", html, StringComparison.Ordinal);
        Assert.Contains("rel=\"noopener noreferrer\"", html, StringComparison.Ordinal);
        Assert.Contains("CI run", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://github.com/a/b/actions/runs/1")]
    [InlineData("javascript:alert(1)")]
    public async Task No_url_or_a_non_https_one_renders_no_link(string? url)
    {
        var html = await RenderCiRunLinkAsync(url);

        Assert.DoesNotContain("<a", html, StringComparison.Ordinal);
        Assert.DoesNotContain("href", html, StringComparison.Ordinal);
    }
}
