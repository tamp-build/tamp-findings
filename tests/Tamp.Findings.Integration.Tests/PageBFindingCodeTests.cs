using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using CategoryPage = Tamp.Findings.Web.Components.Pages.CategoryDetail;
using Peek = Tamp.Findings.Web.Components.Category.FindingCodePeek;

namespace Tamp.Findings.Integration.Tests;

/// <summary>TFND-276: a SAST finding's code, opened from its row on the category page.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBFindingCodeTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private static async Task<(string Name, Guid ProjectId, string Sha, Guid FindingId)> SeedAsync(PageBWorld w)
    {
        var (name, pid, sha) = await w.NewBuiltProjectAsync("code");
        using var scope = w.Host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
        var cvId = db.ComponentVersions.Single(cv => cv.ProjectId == pid && cv.CommitSha == sha).Id;
        var f = new Finding
        {
            ComponentVersionId = cvId, Hash = Guid.NewGuid().ToString("N"), Scanner = ScannerKind.Roslyn,
            RuleId = "CA2100", Severity = Severity.Critical, Title = "Review SQL for injection",
            FilePath = "src/Data/Query.cs", Line = 12, Snippet = "cmd.CommandText = \"SELECT * FROM t WHERE id=\" + id;",
            CodeContext = "void Run(string id)\n{\n    cmd.CommandText = \"SELECT * FROM t WHERE id=\" + id;\n}",
            CodeContextFirstLine = 10,
        };
        db.Findings.Add(f);
        await db.SaveChangesAsync();
        return (name, pid, sha, f.Id);
    }

    [SkippableFact]
    public async Task Show_code_loads_the_flagged_lines_on_demand()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (_, pid, _, findingId) = await SeedAsync(w);

        await using var peek = await PageBRenderHost.RenderAsync<Peek>(w, new Dictionary<string, object?>
        {
            ["ProjectId"] = pid, ["FindingId"] = findingId, ["Severity"] = Severity.Critical,
        });
        Assert.DoesNotContain("CommandText", peek.Text);   // nothing loaded until asked

        Assert.True(await peek.ClickAsync("Show code"));
        Assert.Empty(peek.Errors);
        Assert.Contains("CommandText", peek.Text);
        Assert.Contains("src/Data/Query.cs", peek.Text);
        Assert.Contains("As captured by the build", peek.Text);

        Assert.True(await peek.ClickAsync("Hide code"));
        Assert.DoesNotContain("CommandText", peek.Text);
    }

    [SkippableFact]
    public async Task The_sast_category_row_expands_to_its_code_rule_and_history()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, _, sha, _) = await SeedAsync(w);
        Dictionary<string, object?> Cat(string key) => new() { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha, ["Key"] = key };

        // TFND-277: the row is the toggle; no separate "Show code" button, and nothing loaded until opened.
        await using var sast = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat("sastSevere"));
        Assert.Contains("Review SQL for injection", sast.Text);
        Assert.DoesNotContain("Show code", sast.Text);
        Assert.DoesNotContain("CommandText", sast.Text);

        Assert.True(await sast.ClickWhereAsync(e => e.Name == "tr" && e.Text.Contains("Review SQL for injection", StringComparison.Ordinal)));
        Assert.True(await sast.WaitForAsync("CommandText"), sast.Text);
        Assert.Empty(sast.Errors);
        Assert.Contains("As captured by the build", sast.Text);
        Assert.Contains("What this rule checks", sast.Text);   // CA2100 → Microsoft's rule page
        Assert.Contains("Nobody has judged it yet", sast.Text);
        Assert.Contains("Confirm", sast.Text);
        Assert.Contains("Won't fix", sast.Text);
        Assert.False(await sast.ClickAsync("Block"));
        Assert.DoesNotContain("Redacted preview", sast.Text);

        await using var secrets = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat("secrets"));
        Assert.True(await secrets.ClickWhereAsync(e => e.Name == "tr" && e.Text.Contains("Verified AWS key", StringComparison.Ordinal)));
        Assert.DoesNotContain("Won't fix", secrets.Text);
        Assert.DoesNotContain("What this rule checks", secrets.Text);
    }
}
