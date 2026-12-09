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
    public async Task The_sast_category_list_offers_the_code_and_other_lists_do_not()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, _, sha, _) = await SeedAsync(w);
        Dictionary<string, object?> Cat(string key) => new() { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha, ["Key"] = key };

        await using var sast = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat("sastSevere"));
        Assert.Contains("Review SQL for injection", sast.Text);
        Assert.Contains("Show code", sast.Text);

        await using var secrets = await PageBRenderHost.RenderAsync<CategoryPage>(w, Cat("secrets"));
        Assert.DoesNotContain("Show code", secrets.Text);
    }
}
