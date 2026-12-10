using Bunit;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application;
using Tamp.Findings.Application.Feeds;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Web.Components.Feeds;
using Tamp.Findings.Web.Routing;
using Tamp.Findings.Web.Security;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// The System page's feed panel (TFND-310), RENDERED and USED: it shows each feed's configured
/// source, whether it is on and when it last updated, and an admin can import a feed file through
/// the browser — the path an air-gapped operator takes.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class PageBFeedsPanelTests : IDisposable
{
    private readonly DatabaseFixture _fx;
    private readonly BunitContext _ctx = new();

    public PageBFeedsPanelTests(DatabaseFixture fx)
    {
        _fx = fx;
        if (!_fx.Available) return;

        _ctx.Services.AddFindingsDb(_fx.ConnectionString!);
        // Registered before AddFindingsApplication, as Program.cs does: the KEV feed in offline mode.
        _ctx.Services.AddSingleton(new FeedOptions { Kev = { Url = "" } });
        _ctx.Services.AddFindingsApplication();
        _ctx.Services.AddScoped<RouteScope>();
        _ctx.Services.AddScoped<CurrentUser>();
    }

    public void Dispose()
    {
        _ctx.Dispose();
        GC.SuppressFinalize(this);
    }

    private async Task SignInAsync(bool admin)
    {
        using var seed = _fx.Scope();
        var db = _fx.Db(seed);
        var s = Guid.NewGuid().ToString("N")[..8];
        var user = new User { Login = $"feeds-{s}", DisplayName = "feeds", Email = $"feeds{s}@e.test", IsApproved = true, IsAdmin = admin };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var auth = _ctx.AddAuthorization();
        auth.SetAuthorized(user.Login);
        auth.SetClaims(new System.Security.Claims.Claim(CurrentUser.TampUserIdClaim, user.Id.ToString()));
    }

    private IRenderedComponent<FeedsPanel> Render()
    {
        var panel = _ctx.Render<FeedsPanel>();
        panel.WaitForAssertion(() => Assert.Equal(3, panel.FindAll("tr[data-feed]").Count), TimeSpan.FromSeconds(20));
        return panel;
    }

    [SkippableFact]
    public async Task Each_feed_shows_its_source_state_and_last_update()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await SignInAsync(admin: false);
        var panel = Render();

        var kev = panel.Find("tr[data-feed='kev']").TextContent;
        Assert.Contains("IMPORT ONLY", kev);
        Assert.Contains("not configured", kev);
        Assert.Contains("UTC", kev);   // the fixture's sync

        var mal = panel.Find("tr[data-feed='osv-malicious']").TextContent;
        Assert.Contains("SYNCING", mal);
        Assert.Contains("https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip", mal);
        Assert.Contains("NuGet:", mal);
        Assert.Contains("Stale after 30 days.", mal);

        var enrich = panel.Find("tr[data-feed='enrichment']").TextContent;
        Assert.Contains("ON", enrich);
        Assert.Contains("https://registry.npmjs.org", enrich);

        // Not an admin: the import is visible but closed.
        Assert.True(panel.Find("select").HasAttribute("disabled"));
    }

    [SkippableFact]
    public async Task An_admin_imports_a_kev_catalog_from_the_browser()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await SignInAsync(admin: true);
        var panel = Render();
        var cve = $"CVE-2090-{Guid.NewGuid():N}"[..20];

        panel.FindComponent<InputFile>().UploadFiles(InputFileContent.CreateFromText(
            $$"""{"catalogVersion":"x","vulnerabilities":[{"cveID":"{{cve}}","dateAdded":"2026-12-01"}]}""", "kev.json"));
        panel.FindAll("button").First(b => b.TextContent.Trim() == "Import").Click();

        panel.WaitForAssertion(() => Assert.Contains("Imported kev.json: 1 new", panel.Markup), TimeSpan.FromSeconds(20));
        using var scope = _fx.Scope();
        Assert.True(await _fx.Db(scope).KevAdvisories.AnyAsync(k => k.CveId == cve));
    }

    [SkippableFact]
    public async Task A_failed_import_says_why()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await SignInAsync(admin: true);
        var panel = Render();

        panel.Find("select").Change("npm");
        panel.FindComponent<InputFile>().UploadFiles(InputFileContent.CreateFromText("not a zip", "all.zip"));
        panel.FindAll("button").First(b => b.TextContent.Trim() == "Import").Click();

        panel.WaitForAssertion(() => Assert.Contains("not an OSV all.zip archive", panel.Markup), TimeSpan.FromSeconds(20));
    }
}
