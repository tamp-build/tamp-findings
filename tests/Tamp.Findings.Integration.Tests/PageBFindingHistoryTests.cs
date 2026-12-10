using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using CategoryPage = Tamp.Findings.Web.Components.Pages.CategoryDetail;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-284 on the page: the Resolved section under a category's current findings — which commit
/// fixed it, linked to both builds and to the GitHub diff between them; a scanner that never
/// reran reads as unknown, not fixed.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBFindingHistoryTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    [SkippableFact]
    public async Task The_category_page_lists_what_was_fixed_and_by_which_commit()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, id) = await w.NewProjectAsync("hist");
        string a = (Guid.NewGuid().ToString("N") + "aaaaaaaa")[..40], b = (Guid.NewGuid().ToString("N") + "bbbbbbbb")[..40];

        using (var scope = w.Host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
            var mapped = await db.Projects.SingleAsync(p => p.Id == id);
            (mapped.SourceHostId, mapped.RepoPath) = (SourceHost.GitHubComId, "acme/shop");   // TFND-307
            var now = DateTimeOffset.UtcNow;
            var cvA = new ComponentVersion { ProjectId = id, VersionString = "1.0.0", CommitSha = a, BranchName = "main", CreatedAt = now.AddDays(-3) };
            var cvB = new ComponentVersion { ProjectId = id, VersionString = "1.0.1", CommitSha = b, BranchName = "main", CreatedAt = now.AddDays(-1) };
            db.ComponentVersions.AddRange(cvA, cvB);
            foreach (var (cv, scanners) in new[] { (cvA, new[] { ScannerKind.OpenGrep, ScannerKind.Roslyn }), (cvB, new[] { ScannerKind.OpenGrep }) })
                foreach (var s in scanners)
                    db.ScanRunReceipts.Add(new ScanRunReceipt
                    {
                        ComponentVersionId = cv.Id, Scanner = s, Status = ScanRunStatus.Succeeded,
                        StartedAt = cv.CreatedAt, CompletedAt = cv.CreatedAt, ToolName = s.ToString(),
                    });
            db.Findings.AddRange(
                new Finding
                {
                    ComponentVersionId = cvA.Id, Hash = "hist-og-" + a, Scanner = ScannerKind.OpenGrep, RuleId = "sql-injection",
                    Severity = Severity.High, Title = "SQL built from request input", FilePath = "src/Orders.cs", Line = 42,
                },
                new Finding
                {
                    ComponentVersionId = cvA.Id, Hash = "hist-ro-" + a, Scanner = ScannerKind.Roslyn, RuleId = "CA2100",
                    Severity = Severity.High, Title = "Review SQL queries", FilePath = "src/Repo.cs", Line = 7,
                });
            await db.SaveChangesAsync();
        }

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = b, ["Key"] = "sastSevere" });
        for (var i = 0; i < 100 && !page.Contains("Resolved"); i++) await Task.Delay(100);

        Assert.Empty(page.Errors);
        // The fix is the only resolved row; the unscanned one has its own group, outside the count.
        Assert.Contains("Resolved · 1", page.Text);
        Assert.Contains("Not rescanned · 1", page.Text);
        Assert.Contains($"Roslyn last reported them on {a[..7]}", page.Text);
        Assert.Contains("SQL built from request input", page.Text);
        Assert.Contains("fixed — no longer reported", page.Text);
        Assert.Contains("2 days", page.Text);
        // Roslyn did not run on B: unknown, never "fixed".
        Assert.Contains($"still unknown — not rescanned since {a[..7]}", page.Text);

        var hrefs = page.Elements.Where(e => e.Name == "a").Select(e => e.Attr("href")).ToList();
        Assert.Contains(hrefs, h => h.EndsWith($"/build/{b}/score/sastSevere", StringComparison.Ordinal));
        Assert.Contains(hrefs, h => h.EndsWith($"/build/{a}/score/sastSevere", StringComparison.Ordinal));
        Assert.Contains($"https://github.com/acme/shop/compare/{a}...{b}", hrefs);
    }

    [SkippableFact]
    public async Task Licence_and_coverage_pages_have_no_resolved_section()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, _, sha) = await w.NewCleanProjectAsync("histc");
        foreach (var key in new[] { "license", "coverage" })
        {
            await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w,
                new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha, ["Key"] = key });
            Assert.Empty(page.Errors);
            Assert.DoesNotContain("Resolved ·", page.Text);
        }
    }
}
