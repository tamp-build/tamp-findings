using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Api.Ingest.Raw;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using CategoryPage = Tamp.Findings.Web.Components.Pages.CategoryDetail;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-272 on the page: a commit's rescans summarised on its CVE history row, and a click opening the
/// receipt — packages checked, what it reported, the raw file and its checksum.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBScanReceiptTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private const string Clean = """
        { "results": [ { "source": { "path": "/w/sbom.cdx.json", "type": "sbom" }, "packages": [
          { "package": { "name": "Clean.A", "version": "1.0.0", "ecosystem": "NuGet" } },
          { "package": { "name": "Clean.B", "version": "2.0.0", "ecosystem": "NuGet" } } ] } ] }
        """;

    [SkippableFact]
    public async Task Clicking_a_rescanned_commit_shows_its_runs_and_the_receipt()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, id, sha) = await w.NewCleanProjectAsync("rcpt");

        var raw = Encoding.UTF8.GetBytes(Clean);
        var rawSha = Convert.ToHexStringLower(SHA256.HashData(raw));
        using (var scope = w.Host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
            var cvId = db.ComponentVersions.Single(c => c.ProjectId == id).Id;
            var art = new RawReportArtifact
            {
                ComponentVersionId = cvId, Kind = RawArtifactKind.ScanOutput, Format = "osv-json", FileName = "cve.osv.json",
                SlotKey = $"sha256:{rawSha}", Sha256 = rawSha, SizeBytes = raw.Length, CompressedBytes = RawArtifactStore.Gzip(raw),
            };
            db.RawReportArtifacts.Add(art);
            var day = new DateTimeOffset(DateTimeOffset.UtcNow.Date, TimeSpan.Zero);
            for (var i = 2; i >= 0; i--)
                db.ScanRuns.Add(new ScanRun
                {
                    ComponentVersionId = cvId, Scanner = ScannerKind.OsvScanner, Status = ScanRunStatus.Succeeded,
                    StartedAt = day.AddDays(-i), CompletedAt = day.AddDays(-i).AddSeconds(3), ToolName = "osv-scanner", ToolVersion = "2.3.8",
                    ExitCode = 0, AdvisorySource = "osv.dev API (live query)", PackagesScanned = 2, Ecosystems = "NuGet 2",
                    ReportedAdvisories = [], RawReportArtifact = art,
                });
            await db.SaveChangesAsync();
        }

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha, ["Key"] = "cve" });
        // Three osv-scanner rescans plus the world's Grype receipt: every SCA scan of the commit counts.
        await SettledAsync(page, "scanned 4×");
        Assert.Contains("all clean", page.Text);
        Assert.DoesNotContain("packages checked", page.Text);

        // The commit opens on its latest scan — here the world's Grype receipt, which kept no raw output.
        Assert.True(await page.ClickAsync(sha[..7]));
        await SettledAsync(page, "Raw output not retained");
        // Picking an osv-scanner run in the rescan list switches the receipt to it.
        Assert.True(await page.ClickAsync("osv-scanner"));
        await SettledAsync(page, "packages checked");
        Assert.Empty(page.Errors);
        Assert.Contains("4 scans of this commit", page.Text);
        Assert.Contains("2 packages checked", page.Text);
        Assert.Contains("Nothing reported", page.Text);
        Assert.Contains("osv.dev API (live query)", page.Text);
        Assert.Contains(rawSha, page.Text);
        Assert.Contains("cve.osv.json", page.Text);
    }

    [SkippableFact]
    public async Task A_scan_without_raw_output_says_so_instead_of_looking_empty()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, _, sha) = await w.NewCleanProjectAsync("rcptl");   // its Grype receipt has no run behind it

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha, ["Key"] = "cve" });
        Assert.True(await page.ClickAsync(sha[..7]));
        await SettledAsync(page, "Raw output not retained for this scan");
        Assert.Empty(page.Errors);
        Assert.Contains("grype-db/v6", page.Text);   // the advisory-DB column still reads the receipt notes
    }

    // The receipt panel loads in its own scope after the click's render, so wait for it to land.
    private static async Task SettledAsync(PageBRenderHost page, string text)
    {
        for (var i = 0; i < 100 && !page.Contains(text); i++) await Task.Delay(100);
        Assert.True(page.Contains(text), page.Text[Math.Max(0, page.Text.IndexOf("Scan history", StringComparison.Ordinal))..]);
    }
}
