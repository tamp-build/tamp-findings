using System.Text.RegularExpressions;

namespace Tamp.Findings.Api.Tests;

// TFND-296: on a phone the sidebar stacked above the page, so the first screen was navigation and the page
// heading sat 674px (Portfolio) to 1239px (a project page) down. ADR 0003 §1 always said the sidebar collapses
// to a drawer below the breakpoint. The layout renders statically (no circuit, TFND-270), so the drawer is a
// native [popover] driven by popovertarget, never @onclick. These pin the markup and the CSS that make that work.
public class MobileDrawerTests : IClassFixture<TestApiFactory>
{
    private readonly TestApiFactory _factory;
    public MobileDrawerTests(TestApiFactory factory) => _factory = factory;

    [Theory]
    [InlineData("/portfolio")]
    [InlineData("/c/brewingcoder/p/tamp/build/179fe8b/coverage")]
    [InlineData("/system/audit")]
    public async Task The_sidebar_is_a_popover_the_header_menu_button_opens(string path)
    {
        var body = await _factory.CreateSignedIn().GetStringAsync(path);

        Assert.Matches(new Regex("""<nav class="sidebar" id="primary-nav" popover[ =>"]"""), body);
        Assert.Matches(new Regex("""<button[^>]*class="mobilebar__menu[^"]*"[^>]*popovertarget="primary-nav"|<button[^>]*popovertarget="primary-nav"[^>]*class="mobilebar__menu"""), body);
        // A way out that isn't light-dismiss, for keyboard and switch users.
        Assert.Matches(new Regex("""popovertarget="primary-nav" popovertargetaction="hide"|popovertargetaction="hide" popovertarget="primary-nav"""), body);
        Assert.Contains(">Menu<", body, StringComparison.Ordinal);
        Assert.Contains(">Close menu<", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_viewport_opts_into_safe_area_insets()
    {
        // env(safe-area-inset-*) is 0 unless the page asks for viewport-fit=cover: without it the
        // notch / home-indicator padding in app.css would silently do nothing.
        var body = await _factory.CreateSignedIn().GetStringAsync("/portfolio");
        Assert.Contains("viewport-fit=cover", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_stylesheet_keeps_the_sidebar_on_screen_on_desktop_and_a_drawer_below_900px()
    {
        var css = await _factory.CreateClient().GetStringAsync("/_content/Tamp.Findings.Web/app.css");

        // A [popover] is display:none while closed and position:fixed from the UA stylesheet. The base rule
        // must undo that, or the desktop sidebar would vanish or float over the page.
        var baseRule = Regex.Match(css, @"\r?\n\.sidebar \{[^}]*position: static;[^}]*\}");
        Assert.True(baseRule.Success, "base .sidebar rule must reset the popover's UA position");
        Assert.Contains("margin: 0", baseRule.Value, StringComparison.Ordinal);
        Assert.Contains("border: 0", baseRule.Value, StringComparison.Ordinal);

        var phone = Regex.Match(css, @"@media \(max-width: 900px\) \{\r?\n  \.layout \{ flex-direction: column; \}(?<body>[\s\S]*?)\r?\n\}\r?\n");
        Assert.True(phone.Success, "the 900px block must exist");
        var block = phone.Groups["body"].Value;
        Assert.Contains(".sidebar:not(:popover-open) { display: none; }", block, StringComparison.Ordinal);
        Assert.Contains(".sidebar:popover-open {", block, StringComparison.Ordinal);
        Assert.Contains(".appheader .tabs, .appheader .urlchip { display: none; }", block, StringComparison.Ordinal);
        Assert.Contains("env(safe-area-inset-top)", block, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Category_tab_strips_pan_inside_themselves_instead_of_widening_the_page()
    {
        // The build-history trend switcher has one tab per tamp invocation; findings' own dogfood runs tamp
        // eleven ways, and the strip pushed the body to 1544px at a 1280px viewport (ADR 0003).
        var css = await _factory.CreateClient().GetStringAsync("/_content/Tamp.Findings.Web/app.css");
        var rule = Regex.Match(css, @"\.cattabs \{[^}]*\}");
        Assert.True(rule.Success);
        Assert.Contains("overflow-x: auto", rule.Value, StringComparison.Ordinal);
        Assert.Matches(new Regex(@"\.cattab \{[^}]*flex: none;[^}]*white-space: nowrap;"), css);
    }

    [Fact]
    public async Task Following_a_link_in_the_drawer_closes_it()
    {
        // Enhanced navigation swaps the page under an open popover; without this the drawer would stay over it.
        var js = await _factory.CreateClient().GetStringAsync("/_content/Tamp.Findings.Web/interop.js");
        Assert.Contains("closest('#primary-nav a')", js, StringComparison.Ordinal);
        Assert.Contains("hidePopover()", js, StringComparison.Ordinal);
    }
}
