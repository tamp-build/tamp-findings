using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Retention;
using Tamp.Findings.Application.ScanRuns;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using static Tamp.Findings.Integration.Tests.ApiAHarness;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-272: every scan run is its own record, and osv-scanner's raw JSON is kept as its receipt.
/// The defect: one ScanRunReceipt per (build, scanner), replaced on every ingest — cd37b54 was scanned
/// six times Dec 3–8 and one receipt survived, and the scanner's output was thrown away on the agent.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class ScanRunHistoryTests
{
    private readonly DatabaseFixture _fx;
    public ScanRunHistoryTests(DatabaseFixture fx) => _fx = fx;

    private const string Clean = """
        { "results": [ { "source": { "path": "/w/tamp.findings.cdx.json", "type": "sbom" }, "packages": [
          { "package": { "name": "Humanizer.Core", "version": "2.14.1", "ecosystem": "NuGet" } },
          { "package": { "name": "Polly", "version": "8.4.0", "ecosystem": "NuGet" } } ] } ] }
        """;

    private const string Vulnerable = """
        { "results": [ { "source": { "path": "/w/tamp.findings.cdx.json", "type": "sbom" }, "packages": [
          { "package": { "name": "Humanizer.Core", "version": "2.14.1", "ecosystem": "NuGet" } },
          { "package": { "name": "Newtonsoft.Json", "version": "12.0.1", "ecosystem": "NuGet" },
            "vulnerabilities": [ { "id": "GHSA-5crp-9r3c-p9vr", "aliases": ["CVE-2024-21907"], "database_specific": { "severity": "HIGH" } } ] } ] } ] }
        """;

    private sealed record Ctx(HttpClient Http, string Client, string Project, Guid ProjectId, string Sha);

    private async Task<Ctx> SeedAsync()
    {
        var s = Sfx();
        Guid projectId, userId; string clientName, projectName;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var user = new User { Login = $"srh-{s}", DisplayName = "s", Email = $"s{s}@e.test", IsApproved = true };
            var client = new Client { Name = $"srh-c-{s}" };
            var project = new Project { ClientId = client.Id, Name = $"srh-p-{s}" };
            db.Users.Add(user); db.Clients.Add(client); db.Projects.Add(project);
            await db.SaveChangesAsync();
            (projectId, userId, clientName, projectName) = (project.Id, user.Id, client.Name, project.Name);
        }
        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(projectId, "srh", userId, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new Ctx(http, clientName, projectName, projectId, "cd37b54" + s + new string('0', 25));
    }

    private static async Task<JsonElement> PostAsync(Ctx c, object receipt, string flavor = "net10")
    {
        var resp = await c.Http.PostAsJsonAsync("/ingest/scan-runs", new
        {
            client = c.Client, project = c.Project, version = "1.0.0", commitSha = c.Sha, branch = "main", flavor,
            receipts = new[] { receipt },
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).Clone();
    }

    private static object Osv(DateTimeOffset at, string? json, int findings = 0, int exit = 0) => new
    {
        scanner = "OsvScanner", status = "Succeeded", startedAt = at, completedAt = at.AddSeconds(4), findingsCount = findings,
        toolName = "osv-scanner", toolVersion = "2.3.8", notes = "db=osv.dev API (live query)",
        exitCode = exit, commandLine = "osv-scanner scan source --sbom x --format json --all-packages",
        advisorySource = "osv.dev API (live query)",
        rawOutputBase64 = json is null ? null : Convert.ToBase64String(Encoding.UTF8.GetBytes(json)),
        rawFormat = json is null ? null : "osv-json", rawFileName = json is null ? null : "cve.osv.json",
    };

    private static readonly DateTimeOffset Dec3 = new(2026, 12, 3, 8, 27, 0, TimeSpan.Zero);

    [SkippableFact]
    public async Task Every_rescan_of_a_commit_is_kept_and_the_receipt_points_at_the_latest()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        for (var day = 0; day < 6; day++) await PostAsync(c, Osv(Dec3.AddDays(day), Clean));

        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var runs = await db.ScanRuns.AsNoTracking().Where(r => r.ComponentVersion!.ProjectId == c.ProjectId).OrderBy(r => r.CompletedAt).ToListAsync();
        Assert.Equal(6, runs.Count);
        var receipt = await db.ScanRunReceipts.AsNoTracking().SingleAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId);
        Assert.Equal(runs[^1].Id, receipt.LatestRunId);
        Assert.Equal(runs[^1].CompletedAt, receipt.CompletedAt);

        var history = await scope.ServiceProvider.GetRequiredService<ScanRunQuery>().CommitRunsAsync(c.ProjectId, [c.Sha], ScanRunQuery.Sca);
        Assert.Equal("scanned 6× Dec 3 – Dec 8, all clean", history[c.Sha].Summary());
    }

    [SkippableFact]
    public async Task A_retried_post_of_the_same_run_is_not_a_rescan()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        // Sub-microsecond ticks, as a file mtime has: Postgres keeps microseconds, the match must still hit.
        var at = Dec3.AddTicks(1234567);
        await PostAsync(c, Osv(at, Clean));
        await PostAsync(c, Osv(at, Clean));

        using var scope = _fx.Scope();
        Assert.Equal(1, await _fx.Db(scope).ScanRuns.CountAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId));
    }

    [SkippableFact]
    public async Task Raw_osv_json_is_stored_parsed_and_identical_output_shared_across_rescans()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        var first = (await PostAsync(c, Osv(Dec3, Clean))).GetProperty("runs")[0];
        var second = (await PostAsync(c, Osv(Dec3.AddDays(1), Clean))).GetProperty("runs")[0];

        Assert.Equal("stored", first.GetProperty("rawOutput").GetString());
        Assert.Equal("shared", second.GetProperty("rawOutput").GetString());
        Assert.Equal(2, first.GetProperty("packagesScanned").GetInt32());
        var sha = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Clean)));
        Assert.Equal(sha, first.GetProperty("rawSha256").GetString());

        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var runs = await db.ScanRuns.AsNoTracking().Where(r => r.ComponentVersion!.ProjectId == c.ProjectId).ToListAsync();
        Assert.Single(runs.Select(r => r.RawReportArtifactId).Distinct());
        Assert.All(runs, r => Assert.Equal("NuGet 2", r.Ecosystems));
        Assert.All(runs, r => Assert.Empty(r.ReportedAdvisories!));   // checked, found nothing — not null/unknown
        Assert.Equal(1, await db.RawReportArtifacts.CountAsync(a => a.Kind == RawArtifactKind.ScanOutput && a.ComponentVersion!.ProjectId == c.ProjectId));
    }

    [SkippableFact]
    public async Task The_receipt_shows_what_was_checked_and_its_raw_file_downloads_byte_exact()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        await PostAsync(c, Osv(Dec3, Clean));
        var runId = (await PostAsync(c, Osv(Dec3.AddDays(2), Vulnerable, findings: 1, exit: 1))).GetProperty("runs")[0].GetProperty("runId").GetGuid();

        ScanReceiptView view;
        using (var scope = _fx.Scope())
            view = (await scope.ServiceProvider.GetRequiredService<ScanRunQuery>().ReceiptAsync(c.ProjectId, runId))!;

        Assert.Equal(1, view.Run.ExitCode);
        Assert.Equal("osv.dev API (live query)", view.Run.AdvisorySource);
        Assert.Equal(TimeSpan.FromSeconds(4), view.Run.Duration);
        Assert.Equal(2, view.Report!.Packages.Count);
        var (pkg, vuln) = Assert.Single(view.Report.Reported);
        Assert.Equal(("Newtonsoft.Json", "GHSA-5crp-9r3c-p9vr"), (pkg.Name, vuln.Id));
        // First seen on this commit is the run that reported it, not the commit's first scan.
        var seen = Assert.Single(view.History!.Sightings);
        Assert.Equal(Dec3.AddDays(2).AddSeconds(4), seen.FirstSeen);
        Assert.Contains("GHSA-5crp-9r3c-p9vr first seen Dec 5", view.History.Summary());

        var admin = Http(_fx, await UserAsync(_fx, admin: true));
        var file = await admin.GetAsync($"/raw-artifacts/{view.Raw!.ArtifactId}?componentVersionId={view.Raw.ComponentVersionId}");
        Assert.Equal(HttpStatusCode.OK, file.StatusCode);
        Assert.Equal("application/json", file.Content.Headers.ContentType!.MediaType);
        var bytes = await file.Content.ReadAsByteArrayAsync();
        Assert.Equal(Encoding.UTF8.GetBytes(Vulnerable), bytes);
        Assert.Equal(view.Raw.Sha256, Convert.ToHexStringLower(SHA256.HashData(bytes)));
        Assert.Equal("cve.osv.json", file.Content.Headers.ContentDisposition!.FileName);

        // Scoped to the project: the same run id under another project is not found.
        using var other = _fx.Scope();
        Assert.Null(await other.ServiceProvider.GetRequiredService<ScanRunQuery>().ReceiptAsync(Guid.NewGuid(), runId));
    }

    [SkippableFact]
    public async Task A_scan_from_before_raw_receipts_says_its_output_was_not_retained()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        var runId = (await PostAsync(c, Osv(Dec3, json: null))).GetProperty("runs")[0].GetProperty("runId").GetGuid();

        using var scope = _fx.Scope();
        var view = (await scope.ServiceProvider.GetRequiredService<ScanRunQuery>().ReceiptAsync(c.ProjectId, runId))!;
        Assert.Null(view.Raw);
        Assert.Null(view.Report);
        Assert.StartsWith("Raw output not retained for this scan", view.RawMissingReason);
    }

    [SkippableFact]
    public async Task A_receipt_no_run_backs_still_appears_as_a_scan()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var tree = await ClientProjectAsync(_fx);
        var sha = "legacy" + Sfx() + new string('0', 26);
        Guid receiptId;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var cv = new ComponentVersion { ProjectId = tree.ProjectId, VersionString = "1.0.0", CommitSha = sha, BranchName = "main" };
            var receipt = new ScanRunReceipt
            {
                ComponentVersionId = cv.Id, Scanner = ScannerKind.OsvScanner, Status = ScanRunStatus.Succeeded,
                StartedAt = Dec3, CompletedAt = Dec3, ToolName = "osv-scanner",
            };
            db.ComponentVersions.Add(cv); db.ScanRunReceipts.Add(receipt);
            await db.SaveChangesAsync();
            receiptId = receipt.Id;
        }

        using var read = _fx.Scope();
        var q = read.ServiceProvider.GetRequiredService<ScanRunQuery>();
        var run = Assert.Single((await q.CommitRunsAsync(tree.ProjectId, [sha], ScanRunQuery.Sca))[sha].Runs);
        Assert.True(run.IsLegacyReceipt);
        Assert.Equal(receiptId, run.Id);
        Assert.StartsWith("Raw output not retained", (await q.ReceiptAsync(tree.ProjectId, receiptId))!.RawMissingReason);
    }

    [SkippableFact]
    public async Task Oversized_raw_output_is_refused_but_the_run_is_still_recorded()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        var huge = new string(' ', ScanRunRetention.MaxRawOutputBytes + 16);
        var run = (await PostAsync(c, Osv(Dec3, huge))).GetProperty("runs")[0];
        Assert.Equal("too-large", run.GetProperty("rawOutput").GetString());

        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var stored = await db.ScanRuns.AsNoTracking().SingleAsync(r => r.Id == run.GetProperty("runId").GetGuid());
        Assert.Null(stored.RawReportArtifactId);
        Assert.Equal(0, await db.RawReportArtifacts.CountAsync(a => a.ComponentVersionId == stored.ComponentVersionId));
    }

    [SkippableFact]
    public async Task Other_scanners_keep_their_rescans_too()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        foreach (var day in new[] { 0, 1, 2 })
            await PostAsync(c, new { scanner = "Trivy", status = "Succeeded", startedAt = Dec3.AddDays(day), completedAt = Dec3.AddDays(day), findingsCount = day });

        using var scope = _fx.Scope();
        var counts = await _fx.Db(scope).ScanRuns.AsNoTracking()
            .Where(r => r.ComponentVersion!.ProjectId == c.ProjectId && r.Scanner == ScannerKind.Trivy)
            .OrderBy(r => r.CompletedAt).Select(r => r.FindingsCount).ToListAsync();
        Assert.Equal([0, 1, 2], counts);
    }

    [SkippableFact]
    public async Task Raw_output_is_kept_on_the_newest_runs_only_and_unreferenced_files_are_deleted()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var tree = await ClientProjectAsync(_fx);
        var extra = 3;
        Guid cvId;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var cv = new ComponentVersion { ProjectId = tree.ProjectId, VersionString = "1.0.0", CommitSha = "ret" + Sfx(), BranchName = "main" };
            db.ComponentVersions.Add(cv);
            // A test report on the same build: retention of scan output must never touch it.
            db.RawReportArtifacts.Add(new RawReportArtifact { ComponentVersionId = cv.Id, Kind = RawArtifactKind.TestResults, Format = "trx", SlotKey = "t.trx", Sha256 = "x" });
            for (var i = 0; i < ScanRunRetention.RawOutputRunsKept + extra; i++)
            {
                var art = new RawReportArtifact { ComponentVersionId = cv.Id, Kind = RawArtifactKind.ScanOutput, Format = "osv-json", SlotKey = $"sha256:{i}", Sha256 = $"{i}" };
                db.RawReportArtifacts.Add(art);
                db.ScanRuns.Add(new ScanRun
                {
                    ComponentVersionId = cv.Id, Scanner = ScannerKind.OsvScanner, Status = ScanRunStatus.Succeeded,
                    StartedAt = Dec3.AddDays(i), CompletedAt = Dec3.AddDays(i), RawReportArtifact = art,
                });
            }
            await db.SaveChangesAsync();
            cvId = cv.Id;
        }

        using (var scope = _fx.Scope())
            Assert.Equal(extra, await ScanRunRetention.PruneRawOutputAsync(_fx.Db(scope), cvId, ScannerKind.OsvScanner));

        using var check = _fx.Scope();
        var dbc = _fx.Db(check);
        var runs = await dbc.ScanRuns.AsNoTracking().Where(r => r.ComponentVersionId == cvId).OrderBy(r => r.CompletedAt).ToListAsync();
        Assert.All(runs.Take(extra), r => Assert.True(r.RawOutputPruned && r.RawReportArtifactId is null));
        Assert.All(runs.Skip(extra), r => Assert.NotNull(r.RawReportArtifactId));
        Assert.Equal(ScanRunRetention.RawOutputRunsKept, await dbc.RawReportArtifacts.CountAsync(a => a.ComponentVersionId == cvId && a.Kind == RawArtifactKind.ScanOutput));
        Assert.Equal(1, await dbc.RawReportArtifacts.CountAsync(a => a.ComponentVersionId == cvId && a.Kind == RawArtifactKind.TestResults));
        Assert.StartsWith("Raw output pruned",
            (await check.ServiceProvider.GetRequiredService<ScanRunQuery>().ReceiptAsync(tree.ProjectId, runs[0].Id))!.RawMissingReason);
    }
}
