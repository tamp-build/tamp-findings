using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Web.Components.Pages;
using Tamp.Findings.Web.Routing;
using Tamp.Findings.Web.Security;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// The unauthorized-components filter reloads on every keystroke (TFND-286).
///
/// Each reload ran on the circuit's one FindingsDbContext, and nothing waited for the previous
/// one — so typing while the list was still loading (the filter is live from the first render)
/// or simply typing faster than a query returns put two operations on one context: "A second
/// operation was started on this context instance", an unhandled exception in an event handler,
/// which ends the circuit. Same class as the Portfolio's, found by the sweep for it.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class PageBBannedComponentsDbContextTests : IDisposable
{
    private readonly string _app = ParkedQuery.NewApp();
    private readonly DatabaseFixture _fx;
    private readonly BunitContext _ctx = new();

    public PageBBannedComponentsDbContextTests(DatabaseFixture fx)
    {
        _fx = fx;
        if (!_fx.Available) return;

        _ctx.Services.AddFindingsDb(ParkedQuery.Tag(_fx.ConnectionString!, _app));
        _ctx.Services.AddFindingsApplication();
        _ctx.Services.AddScoped<RouteScope>();
        _ctx.Services.AddScoped<CurrentUser>();
    }

    public void Dispose()
    {
        _ctx.Dispose();
        GC.SuppressFinalize(this);
    }

    [SkippableFact]
    public async Task Typing_while_the_list_is_loading_reloads_beside_it_and_the_last_filter_wins()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        var tag = $"tfnd286x{Guid.NewGuid():N}"[..16];
        using (var seed = _fx.Scope())
        {
            var db = _fx.Db(seed);
            var user = new User { Login = $"tfnd286-{Guid.NewGuid():N}"[..18], DisplayName = "An Admin", IsApproved = true, IsAdmin = true };
            db.Users.Add(user);
            db.BannedComponents.Add(new BannedComponent
            {
                Purl = $"pkg:npm/{tag}", Source = "manual", Reason = "TFND-286",
                Active = true, CreatedAt = DateTimeOffset.UtcNow, UpdatedAt = DateTimeOffset.UtcNow,
            });
            await db.SaveChangesAsync();

            var auth = _ctx.AddAuthorization();
            auth.SetAuthorized(user.Login);
            auth.SetClaims(new System.Security.Claims.Claim(CurrentUser.TampUserIdClaim, user.Id.ToString()));
        }

        IRenderedComponent<BannedComponents> page;
        await using (var _ = await ParkedQuery.LockAsync(_fx.ConnectionString!, "BannedComponents"))
        {
            page = _ctx.Render<BannedComponents>();
            await ParkedQuery.WaitAsync(_fx.ConnectionString!, _app);   // the first load, parked

            // Two keystrokes while it is parked: each reload must get a context of its own.
            var filter = page.Find("input[placeholder='pkg:npm/…']");
            filter.Input("pkg:npm/tfnd");
            filter.KeyUp(new KeyboardEventArgs { Key = "d" });
            filter.Input($"pkg:npm/{tag}");
            filter.KeyUp(new KeyboardEventArgs { Key = "x" });
            await ParkedQuery.WaitAsync(_fx.ConnectionString!, _app, count: 3);
        }

        // Released: the loads finish in whatever order, and the table shows the LAST filter's
        // answer — the one seeded row — not whichever query happened to return last.
        page.WaitForAssertion(() =>
        {
            Assert.Contains($"pkg:npm/{tag}", page.Markup, StringComparison.Ordinal);
            Assert.Single(page.FindAll("tbody tr"));
        }, TimeSpan.FromSeconds(20));
        Assert.Equal(0, await ParkedQuery.SettleAsync(_fx.ConnectionString!, _app));
    }
}
