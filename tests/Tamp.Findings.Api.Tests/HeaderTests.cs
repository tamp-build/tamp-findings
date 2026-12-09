using Microsoft.AspNetCore.Mvc.Testing;

namespace Tamp.Findings.Api.Tests;

// The header (TFND-65). The URL chip is the visible proof that deep linking
// works — problem 1 on the brief's list was that nothing was addressable.
public class HeaderTests : IClassFixture<TestApiFactory>
{
    private readonly TestApiFactory _factory;

    public HeaderTests(TestApiFactory factory) => _factory = factory;

    [Fact]
    public async Task The_url_chip_shows_the_current_deep_link()
    {
        var client = _factory.CreateSignedIn();

        var body = await client.GetStringAsync("/c/brewingcoder/p/tamp/build/179fe8b/sast/src/Api/Program.cs");

        // The whole selection, slashes intact — a truncated or re-encoded path
        // would not be pasteable, which is the point of showing it.
        Assert.Contains("/c/brewingcoder/p/tamp/build/179fe8b/sast/src/Api/Program.cs", body, StringComparison.Ordinal);
        Assert.Contains("copy link", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_active_explorer_spine_takes_its_own_tab()
    {
        // So the reader can see which of the five they are in without opening
        // the sidebar.
        var client = _factory.CreateSignedIn();

        var body = await client.GetStringAsync("/c/brewingcoder/p/tamp/build/179fe8b/coverage");

        Assert.Contains("tab--active", body, StringComparison.Ordinal);
        Assert.Contains(">coverage<", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_system_tab_is_marked_as_instance_level()
    {
        var client = _factory.CreateSignedIn();

        var body = await client.GetStringAsync("/system/audit");

        // The strip marks System differently because it sits outside any
        // client or project scope.
        Assert.Contains("tab--system", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Project_tabs_are_absent_outside_a_project()
    {
        var client = _factory.CreateSignedIn();

        var body = await client.GetStringAsync("/portfolio");

        Assert.DoesNotContain(">Project hub<", body, StringComparison.Ordinal);
        Assert.DoesNotContain(">Attestation<", body, StringComparison.Ordinal);
        // Portfolio and System always survive.
        Assert.Contains(">Portfolio<", body, StringComparison.Ordinal);
        Assert.Contains(">System<", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_build_stamp_appears_only_when_a_build_is_in_scope()
    {
        var client = _factory.CreateSignedIn();

        var withBuild = await client.GetStringAsync("/c/brewingcoder/p/tamp/build/179fe8b");
        var withoutBuild = await client.GetStringAsync("/c/brewingcoder/p/tamp/poam");

        // "Canonical" is a real distinction — a non-canonical build does not
        // drive gates or attestation — so it must not appear where there is no
        // build at all.
        Assert.Contains("Canonical", withBuild, StringComparison.Ordinal);
        Assert.DoesNotContain("Canonical", withoutBuild, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_anonymous_visitor_is_offered_sign_in_rather_than_an_account_menu()
    {
        var client = _factory.CreateClient();

        var body = await client.GetStringAsync("/dev/primitives");

        Assert.Contains("Sign in", body, StringComparison.Ordinal);
        Assert.DoesNotContain("account__trigger", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signed_in_visitor_gets_the_account_control_with_their_initials()
    {
        var client = _factory.CreateSignedIn(login: "scott.singleton");

        var body = await client.GetStringAsync("/portfolio");

        Assert.Contains("account__trigger", body, StringComparison.Ordinal);
        Assert.Contains("scott.singleton", body, StringComparison.Ordinal);
        // "scott.singleton" splits on the dot into two parts -> "SS".
        Assert.Contains(">SS<", body, StringComparison.Ordinal);
    }

    // ---- TFND-270: the header renders statically, so every control must work
    // without a circuit. These read the server-rendered HTML exactly as a
    // browser receives it; an @onclick would render here and do nothing.

    [Fact]
    public async Task Header_tabs_are_links_to_their_screens()
    {
        var client = _factory.CreateSignedIn();

        var body = await client.GetStringAsync("/c/brewingcoder/p/tamp/build/179fe8b");

        Assert.Contains("href=\"/portfolio\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/c/brewingcoder/p/tamp/poam\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/c/brewingcoder/p/tamp/vex\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/c/brewingcoder/p/tamp/build/179fe8b/attestation\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/c/brewingcoder/p/tamp/settings/policy\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/c/brewingcoder/p/tamp/settings/keys\"", body, StringComparison.Ordinal);
        Assert.DoesNotContain("<button type=\"button\" role=\"tab\"", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_account_menu_is_a_native_disclosure()
    {
        var client = _factory.CreateSignedIn(login: "scott.singleton");

        var body = await client.GetStringAsync("/portfolio");

        // <details> opens without any script; the old @onclick toggle never opened.
        Assert.Contains("<details class=\"account\" data-menu", body, StringComparison.Ordinal);
        Assert.Contains("<summary class=\"account__trigger\"", body, StringComparison.Ordinal);
        Assert.Contains("/auth/logout", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Copy_link_is_handled_by_the_page_script_not_a_circuit()
    {
        var client = _factory.CreateSignedIn();

        var body = await client.GetStringAsync("/portfolio");

        Assert.Contains("data-copy-url", body, StringComparison.Ordinal);
        Assert.Contains("data-copied-label=", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_density_toggle_sets_a_cookie_and_comes_back()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var resp = await client.GetAsync("/view/prefs?density=compact&returnUrl=%2Fportfolio%3Fx%3D1");

        Assert.Equal(System.Net.HttpStatusCode.Redirect, resp.StatusCode);
        Assert.Equal("/portfolio?x=1", resp.Headers.Location?.OriginalString);
        var cookie = Assert.Single(resp.Headers.GetValues("Set-Cookie"), c => c.StartsWith("tf.density=", StringComparison.Ordinal));
        Assert.StartsWith("tf.density=Compact", cookie, StringComparison.Ordinal);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task The_density_cookie_drives_the_shell_and_the_toggle_label()
    {
        var client = _factory.CreateSignedIn();
        using var req = new HttpRequestMessage(HttpMethod.Get, "/portfolio");
        req.Headers.Add("Cookie", "tf.density=Compact; tf.deltas=false");

        var body = await (await client.SendAsync(req)).Content.ReadAsStringAsync();

        Assert.Contains("layout density-compact", body, StringComparison.Ordinal);
        // The toggle now offers the way back.
        Assert.Contains("/view/prefs?density=comfortable", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_deltas_toggle_appears_with_a_build_and_reflects_the_cookie()
    {
        var client = _factory.CreateSignedIn();
        using var req = new HttpRequestMessage(HttpMethod.Get, "/c/brewingcoder/p/tamp/build/179fe8b");
        req.Headers.Add("Cookie", "tf.deltas=false");

        var body = await (await client.SendAsync(req)).Content.ReadAsStringAsync();

        Assert.Contains("/view/prefs?deltas=true", body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("//evil.example/x")]
    [InlineData("/\\evil.example")]
    [InlineData("https://evil.example/")]
    [InlineData("")]
    public async Task The_preference_endpoint_is_not_an_open_redirect(string returnUrl)
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var resp = await client.GetAsync("/view/prefs?deltas=false&returnUrl=" + Uri.EscapeDataString(returnUrl));

        Assert.Equal(System.Net.HttpStatusCode.Redirect, resp.StatusCode);
        Assert.Equal("/", resp.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Garbage_preference_values_set_nothing()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var resp = await client.GetAsync("/view/prefs?density=42&deltas=maybe&returnUrl=%2F");

        Assert.False(resp.Headers.Contains("Set-Cookie"));
    }
}
