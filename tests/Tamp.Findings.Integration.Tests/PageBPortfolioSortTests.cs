using AngleSharp.Dom;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using Tamp.Findings.Web.Components.Pages;
using Tamp.Findings.Web.Routing;
using Tamp.Findings.Web.Security;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// The Portfolio table's order, RENDERED (TFND-302).
///
/// The page answers "which project is worst right now", so it opens on score, worst
/// first, with the Score header shown as the active column. It used to open on Client
/// ascending. PortfolioSortTests (Api.Tests) covers the order over every case without
/// a database; this checks the page actually uses it, with scores computed by the real
/// roll-up rather than handed in.
///
/// The shared test database holds every other suite's projects too, so each test seeds
/// a client of its own and narrows the table to it with the page's client filter.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class PageBPortfolioSortTests : IDisposable
{
    private readonly DatabaseFixture _fx;
    private readonly BunitContext _ctx = new();

    public PageBPortfolioSortTests(DatabaseFixture fx)
    {
        _fx = fx;
        if (!_fx.Available) return;

        // The host's own registrations, in bUnit's own container: see
        // PageBPortfolioClientDialogTests for why services are not borrowed from the fixture.
        _ctx.Services.AddFindingsDb(_fx.ConnectionString!);
        _ctx.Services.AddFindingsApplication();
        _ctx.Services.AddScoped<RouteScope>();
        _ctx.Services.AddScoped<CurrentUser>();
    }

    public void Dispose()
    {
        _ctx.Dispose();
        GC.SuppressFinalize(this);
    }

    private sealed record Seeded(string Client, string Worst, string TieA, string TieB, string Never);

    /// <summary>
    /// One client holding: a project with critical SAST findings (the worst), two clean
    /// builds whose scores are equal (the tie), and one that never ingested a build
    /// (unscored). Names are chosen so that alphabetical order is NOT the score order:
    /// "a-worst" would lead an alphabetical sort anyway, so the worst is "z-worst".
    /// </summary>
    private async Task<Seeded> SeedAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);

        var suffix = Guid.NewGuid().ToString("N")[..8];
        var client = new Client { Name = $"sort-{suffix}" };
        db.Clients.Add(client);

        Project NewProject(string name)
        {
            var p = new Project { ClientId = client.Id, Name = name };
            db.Projects.Add(p);
            return p;
        }

        ComponentVersion Build(Project p)
        {
            var cv = new ComponentVersion
            {
                ProjectId = p.Id, VersionString = "1.0.0",
                CommitSha = (Guid.NewGuid().ToString("N") + "00000000")[..40], BranchName = "main",
            };
            db.ComponentVersions.Add(cv);
            return cv;
        }

        var worst = NewProject($"z-worst-{suffix}");
        var worstBuild = Build(worst);
        for (var i = 0; i < 3; i++)
        {
            db.Findings.Add(new Finding
            {
                ComponentVersionId = worstBuild.Id, Hash = Guid.NewGuid().ToString("N"),
                Scanner = ScannerKind.OpenGrep, RuleId = $"sort-rule-{i}", Severity = Severity.Critical,
                Title = "SQL injection", FilePath = $"src/Thing{i}.cs", Line = 1,
            });
        }

        // Created b-then-a so insertion order cannot pass for the name tie-break.
        var tieB = NewProject($"m-tie-b-{suffix}");
        Build(tieB);
        var tieA = NewProject($"m-tie-a-{suffix}");
        Build(tieA);

        // "a-" would lead every ascending name order; unscored has to sort last anyway.
        var never = NewProject($"a-never-{suffix}");

        await db.SaveChangesAsync();

        // Seeded straight into the database, past the writer hooks that would have stored each
        // project's status (TFND-304), so store them the way the worker would. The page loads the
        // whole shared database, and only re-derives a few missing rows per view itself.
        await scope.ServiceProvider.GetRequiredService<Tamp.Findings.Application.Projects.ProjectStatusSweeper>()
            .RunAsync(new Tamp.Findings.Application.Projects.ProjectStatusRefreshRequest(
                false, [worst.Id, tieB.Id, tieA.Id, never.Id], []));
        return new Seeded(client.Name, worst.Name, tieA.Name, tieB.Name, never.Name);
    }

    private async Task SignInAsAdminAsync()
    {
        using var seed = _fx.Scope();
        var db = _fx.Db(seed);
        var user = new User
        {
            Login = $"sort-{Guid.NewGuid():N}"[..18], DisplayName = "An Admin",
            IsApproved = true, IsAdmin = true,
        };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var auth = _ctx.AddAuthorization();
        auth.SetAuthorized(user.Login);
        auth.SetClaims(new System.Security.Claims.Claim(CurrentUser.TampUserIdClaim, user.Id.ToString()));
    }

    /// <summary>Render, wait for the roll-up, and narrow the table to the seeded client.</summary>
    private async Task<(IRenderedComponent<Portfolio> Page, Seeded Seeded)> RenderAsync()
    {
        var seeded = await SeedAsync();
        await SignInAsAdminAsync();

        var page = _ctx.Render<Portfolio>();
        page.WaitForAssertion(
            () => Assert.DoesNotContain("Loading…", page.Markup, StringComparison.Ordinal),
            TimeSpan.FromSeconds(30));

        page.Find("select.select").Change(seeded.Client);
        page.WaitForAssertion(() => Assert.Equal(4, ProjectOrder(page).Length));
        return (page, seeded);
    }

    private static string[] ProjectOrder(IRenderedComponent<Portfolio> page) =>
        page.FindAll("td.portfolio__project").Select(td => td.TextContent.Trim()).ToArray();

    private static IElement Header(IRenderedComponent<Portfolio> page, string label) =>
        page.FindAll("th.sortable").Single(th => th.TextContent.Trim().StartsWith(label, StringComparison.Ordinal));

    private static void AssertActive(IRenderedComponent<Portfolio> page, string label, string caret)
    {
        var active = page.FindAll("th.sortable--active");
        var th = Assert.Single(active);
        Assert.StartsWith(label, th.TextContent.Trim(), StringComparison.Ordinal);
        Assert.Contains(caret, th.TextContent, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task It_opens_on_score_worst_first_with_ties_by_name_and_unscored_last()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (page, s) = await RenderAsync();

        AssertActive(page, "Score", "▼");
        Assert.Equal([s.Worst, s.TieA, s.TieB, s.Never], ProjectOrder(page));
    }

    [SkippableFact]
    public async Task Ascending_score_keeps_unscored_last()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (page, s) = await RenderAsync();

        // Score is already active, so a click toggles it.
        Header(page, "Score").Click();

        AssertActive(page, "Score", "▲");
        Assert.Equal([s.TieA, s.TieB, s.Worst, s.Never], ProjectOrder(page));
    }

    [SkippableFact]
    public async Task Clicking_score_from_another_column_starts_worst_first()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (page, s) = await RenderAsync();

        Header(page, "Project").Click();
        AssertActive(page, "Project", "▲");
        Assert.Equal([s.Never, s.TieA, s.TieB, s.Worst], ProjectOrder(page));

        Header(page, "Score").Click();
        AssertActive(page, "Score", "▼");
        Assert.Equal([s.Worst, s.TieA, s.TieB, s.Never], ProjectOrder(page));
    }
}
