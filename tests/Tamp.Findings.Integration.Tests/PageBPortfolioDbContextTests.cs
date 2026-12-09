using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Web.Components.Pages;
using Tamp.Findings.Web.Routing;
using Tamp.Findings.Web.Security;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// The Portfolio must never have two things in flight on one DbContext (TFND-286).
///
/// It showed up as an intermittent Npgsql failure in PageBPortfolioClientDialogTests under
/// load ("Received backend message RowDescription while expecting ReadyForQueryMessage",
/// 1 in 909, passing in isolation): a slow roll-up, and the test's teardown disposing the
/// context the roll-up was still reading from.
///
/// A slow roll-up is a WINDOW. The header's actions are live while the table still says
/// "Loading…" (TFND-261), and the circuit can be torn down under it. Both used to reach the
/// one circuit-scoped FindingsDbContext the roll-up was mid-query on. These tests hold that
/// window open deterministically (<see cref="ParkedQuery"/>: a lock on ComponentVersions,
/// which only the roll-up reads) and do the two things a real user does inside it.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class PageBPortfolioDbContextTests : IDisposable
{
    private readonly string _app = ParkedQuery.NewApp();
    private readonly DatabaseFixture _fx;
    private readonly BunitContext _ctx = new();
    private bool _disposed;

    public PageBPortfolioDbContextTests(DatabaseFixture fx)
    {
        _fx = fx;
        if (!_fx.Available) return;

        // The host's own registrations, as PageBPortfolioClientDialogTests does — with the
        // page's connections tagged so the test can see them in pg_stat_activity.
        _ctx.Services.AddFindingsDb(ParkedQuery.Tag(_fx.ConnectionString!, _app));
        _ctx.Services.AddFindingsApplication();
        _ctx.Services.AddScoped<RouteScope>();
        _ctx.Services.AddScoped<CurrentUser>();
    }

    public void Dispose()
    {
        if (!_disposed) _ctx.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <summary>An admin, and one project so the roll-up has a per-project query to make.</summary>
    private async Task SeedAndSignInAsync()
    {
        using var seed = _fx.Scope();
        var db = _fx.Db(seed);
        var user = new User
        {
            Login = $"tfnd286-{Guid.NewGuid():N}"[..18], DisplayName = "An Admin",
            IsApproved = true, IsAdmin = true,
        };
        var client = new Client { Name = $"tfnd286-{Guid.NewGuid():N}"[..20] };
        db.Users.Add(user);
        db.Clients.Add(client);
        db.Projects.Add(new Project { Name = "portfolio-lock", ClientId = client.Id });
        await db.SaveChangesAsync();

        var auth = _ctx.AddAuthorization();
        auth.SetAuthorized(user.Login);
        auth.SetClaims(new System.Security.Claims.Claim(CurrentUser.TampUserIdClaim, user.Id.ToString()));
    }

    private static AngleSharp.Dom.IElement Button(IRenderedComponent<Portfolio> page, string text) =>
        page.FindAll("button").First(b => b.TextContent.Contains(text, StringComparison.Ordinal));

    [SkippableFact]
    public async Task An_action_taken_while_the_roll_up_is_loading_runs_beside_it_not_on_its_context()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await SeedAndSignInAsync();

        IRenderedComponent<Portfolio> page;
        await using (var _ = await ParkedQuery.LockAsync(_fx.ConnectionString!, "ComponentVersions"))
        {
            page = _ctx.Render<Portfolio>();
            await ParkedQuery.WaitAsync(_fx.ConnectionString!, _app);

            // The header is live during the load (TFND-261) — that is the point of it. Opening
            // New project lists the clients, beside the roll-up's parked query. Before the fix
            // this threw "A second operation was started on this context instance".
            page.WaitForAssertion(() => Assert.Null(Button(page, "New project").GetAttribute("disabled")),
                TimeSpan.FromSeconds(10));
            Button(page, "New project").Click();
            page.WaitForAssertion(
                () => Assert.Contains("Project names are unique per client", page.Markup, StringComparison.Ordinal),
                TimeSpan.FromSeconds(10));
            Assert.Contains("Loading…", page.Markup, StringComparison.Ordinal);
        }

        // Lock released: the roll-up finishes, and finishes well. Generous, because an admin's
        // roll-up scores every project in the shared test database; how long that takes is not
        // what this test is about.
        page.WaitForAssertion(
            () => Assert.DoesNotContain("Loading…", page.Markup, StringComparison.Ordinal),
            TimeSpan.FromSeconds(90));
        Assert.DoesNotContain("Could not load the portfolio", page.Markup, StringComparison.Ordinal);
        Assert.Contains("portfolio-lock", page.Markup, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task Tearing_the_page_down_mid_load_does_not_touch_the_context_the_load_is_using()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await SeedAndSignInAsync();

        Task dispose;
        bool finishedWhileParked;
        await using (var _ = await ParkedQuery.LockAsync(_fx.ConnectionString!, "ComponentVersions"))
        {
            _ctx.Render<Portfolio>();
            await ParkedQuery.WaitAsync(_fx.ConnectionString!, _app);

            // A circuit closing (tab shut, navigated away) disposes its scope while the
            // roll-up's query is parked server-side. Before the fix that scope owned the
            // roll-up's context, so teardown closed a connection the roll-up was still
            // reading: here it blocked on it; under load it failed in Npgsql.
            dispose = Task.Run(() => { _disposed = true; _ctx.Dispose(); });
            finishedWhileParked = await Task.WhenAny(dispose, Task.Delay(TimeSpan.FromSeconds(5))) == dispose;
        }

        // Lock released: whatever the teardown was waiting on now runs into it.
        var thrown = await Record.ExceptionAsync(() => dispose.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Null(thrown);
        Assert.True(finishedWhileParked, "Teardown waited on the roll-up's parked query.");

        // And the torn-down page leaves nothing behind: teardown cancels the roll-up, and the
        // container closing closes the pool. Before the data source was container-owned its
        // idle connections outlived every test by the pool's five-minute idle lifetime, which
        // is what ran CI's Postgres out of slots (53300).
        Assert.Equal(0, await ParkedQuery.SettleAsync(_fx.ConnectionString!, _app));
        Assert.Equal(0, await ParkedQuery.ClosedAsync(_fx.ConnectionString!, _app));
    }
}
