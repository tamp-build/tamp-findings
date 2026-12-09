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
}
