using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Api.Contracts;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.History;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Triage;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Hashing;
using Tamp.Findings.Domain.History;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-284: "which build fixed it", through the real ingest endpoints across several commits.
/// The claims under test are the ones that are easy to get wrong: silence from a scanner that
/// did not run is not a fix, a dismissal is not a fix, one commit is one row however many
/// flavors it was posted as, and a CVE fixed by a version bump is one finding, not two.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class FindingHistoryIntegrationTests
{
    private readonly DatabaseFixture _fx;
    public FindingHistoryIntegrationTests(DatabaseFixture fx) => _fx = fx;

    private sealed record World(HttpClient Http, string Client, string Project, Guid ProjectId, User Admin);

    private async Task<World> SeedAsync()
    {
        var s = Guid.NewGuid().ToString("N")[..8];
        var admin = new User { Login = $"fh-admin-{s}", DisplayName = "admin", Email = $"fh-{s}@e.test", IsApproved = true, IsAdmin = true };
        var client = new Client { Name = $"fh-c-{s}" };
        var project = new Project { ClientId = client.Id, Name = $"fh-p-{s}" };
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.Users.Add(admin);
            db.Clients.Add(client);
            db.Projects.Add(project);
            await db.SaveChangesAsync();
        }
        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(project.Id, "fh", admin.Id, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new World(http, client.Name, project.Name, project.Id, admin);
    }

    private static string NewSha() => (Guid.NewGuid().ToString("N") + "00000000")[..40];

    private static object Ctx(World w, string sha, string? flavor) =>
        new { client = w.Client, project = w.Project, version = "1.0." + sha[..6], commitSha = sha, branch = "main", flavor };

    private static async Task ReceiptAsync(World w, string sha, string scanner, string status = "Succeeded", string? flavor = null)
    {
        var r = await w.Http.PostAsJsonAsync("/ingest/scan-runs", new
        {
            client = w.Client, project = w.Project, version = "1.0." + sha[..6], commitSha = sha, branch = "main", flavor,
            receipts = new[] { new { scanner, status, startedAt = DateTimeOffset.UtcNow, completedAt = DateTimeOffset.UtcNow, findingsCount = 0 } },
        });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    private static object F(string rule, string severity = "High", string path = "src/A.cs", string snippet = "var x = Danger();", int line = 10) =>
        new { ruleId = rule, severity, title = $"{rule} in {path}", filePath = path, line, snippet };

    /// <summary>A successful scan, then its findings (possibly none).</summary>
    private static async Task ScanAsync(World w, string sha, string scanner, string? flavor = null, params object[] findings)
    {
        await ReceiptAsync(w, sha, scanner, flavor: flavor);
        await FindingsAsync(w, sha, scanner, flavor, findings);
    }

    private static async Task FindingsAsync(World w, string sha, string scanner, string? flavor, object[] findings)
    {
        var r = await w.Http.PostAsJsonAsync("/ingest/findings", new
        {
            client = w.Client, project = w.Project, version = "1.0." + sha[..6], commitSha = sha, branch = "main", flavor, scanner, findings,
        });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    private async Task<FindingHistoryView> HistoryAsync(World w, string category, DateTimeOffset? since = null)
    {
        using var scope = _fx.Scope();
        return await scope.ServiceProvider.GetRequiredService<FindingHistoryQuery>().LoadAsync(w.ProjectId, category, since);
    }

    [SkippableFact]
    public async Task Absence_is_a_fix_only_on_a_commit_where_the_scanner_succeeded()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha(), c = NewSha();

        // A: both scanners report a finding.
        await ScanAsync(w, a, "OpenGrep", null, F("og.rule"));
        await ScanAsync(w, a, "Roslyn", null, F("CA2100", path: "src/B.cs"));
        // B: a build with no scans at all — its silence proves nothing.
        await ReceiptAsync(w, b, "Trivy");
        // C: OpenGrep runs clean; Roslyn's run FAILED and posts nothing.
        await ScanAsync(w, c, "OpenGrep");
        await ReceiptAsync(w, c, "Roslyn", status: "Failed");

        var view = await HistoryAsync(w, "sastSevere");

        Assert.Equal(c, view.AsOf!.Sha);
        var fixedRow = Assert.Single(view.Rows, r => r.Detail == "OpenGrep · og.rule");
        Assert.Equal(HistoryKind.Fixed, fixedRow.Kind);
        Assert.Equal(a, fixedRow.Introduced.Sha);
        Assert.Equal(a, fixedRow.LastSeen.Sha);
        Assert.Equal(c, fixedRow.ResolvedBy!.Sha);   // not B: B never scanned
        Assert.False(fixedRow.ResolvedByRescan);
        Assert.Equal(Severity.High, fixedRow.Severity);

        var unknown = Assert.Single(view.Rows, r => r.Detail == "Roslyn · CA2100");
        Assert.Equal(HistoryKind.NotRescanned, unknown.Kind);
        Assert.Null(unknown.ResolvedBy);
        Assert.Equal(a, unknown.LastSeen.Sha);
    }

    [SkippableFact]
    public async Task A_commit_posted_as_several_flavors_is_one_commit()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha();

        // A: the net10 flavor scans and finds it; the web and unflavored builds of the same commit carry nothing.
        await ScanAsync(w, a, "OpenGrep", "net10", F("og.rule"));
        await ReceiptAsync(w, a, "Trivy", flavor: "web");
        await ReceiptAsync(w, a, "Trivy");
        // B: net10 scans clean; a web build of B has nothing to say about OpenGrep.
        await ScanAsync(w, b, "OpenGrep", "net10");
        await ReceiptAsync(w, b, "Trivy", flavor: "web");

        var row = Assert.Single((await HistoryAsync(w, "sastSevere")).Rows);
        Assert.Equal(HistoryKind.Fixed, row.Kind);
        Assert.Equal(a, row.Introduced.Sha);
        Assert.Equal(b, row.ResolvedBy!.Sha);
        Assert.Empty(row.Earlier);
    }

    [SkippableFact]
    public async Task A_dismissed_finding_reads_as_dismissed_by_who_and_why_not_fixed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha();
        const string rule = "SQLServer", path = ".github/workflows/ci.yml", preview = "sqlserver://:****@localhost";
        var secret = new { ruleId = rule, severity = "High", title = "Potential SQLServer secret", filePath = path, line = 33, snippet = preview };
        await ScanAsync(w, a, "TruffleHog", null, secret);

        using (var scope = _fx.Scope())
        {
            var key = new TriageKey(ScannerKind.TruffleHog, rule, FindingHasher.Compute(ScannerKind.TruffleHog, rule, path, preview, 33));
            var result = await scope.ServiceProvider.GetRequiredService<FindingTriageService>().ApplyAsync(
                Principal.For(w.Admin.Id, w.Admin.Login, true, []), w.ProjectId, "secrets", key,
                TriageAction.FalsePositive, "test fixture credential, never real");
            Assert.True(result.Success, result.Error);
        }
        // B: still reported — and carried as dismissed by ingest.
        await ScanAsync(w, b, "TruffleHog", null, secret);

        var row = Assert.Single((await HistoryAsync(w, "secrets")).Rows);
        Assert.Equal(HistoryKind.Dismissed, row.Kind);
        Assert.Null(row.ResolvedBy);
        Assert.Equal("false positive", row.Dismissal!.How);
        Assert.Equal(w.Admin.Login, row.Dismissal.By);
        Assert.Equal("test fixture credential, never real", row.Dismissal.Reason);
        Assert.Equal(b, row.LastSeen.Sha);
    }

    [SkippableFact]
    public async Task A_sast_wont_fix_is_dismissed_and_a_confirm_is_not()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha();
        await ScanAsync(w, a, "OpenGrep", null, F("og.accepted"), F("og.confirmed", path: "src/C.cs"));

        async Task TriageAsync(string rule, string path, TriageAction action, string reason, DateTimeOffset? due = null)
        {
            using var scope = _fx.Scope();
            var key = new TriageKey(ScannerKind.OpenGrep, rule, FindingHasher.Compute(ScannerKind.OpenGrep, rule, path, "var x = Danger();", 10));
            var result = await scope.ServiceProvider.GetRequiredService<FindingTriageService>().ApplyAsync(
                Principal.For(w.Admin.Id, w.Admin.Login, true, []), w.ProjectId, "sastSevere", key, action, reason, due);
            Assert.True(result.Success, result.Error);
        }
        await TriageAsync("og.accepted", "src/A.cs", TriageAction.WontFix, "internal tool, input is trusted", DateTimeOffset.UtcNow.AddDays(30));
        await TriageAsync("og.confirmed", "src/C.cs", TriageAction.Acknowledge, "real, fixing next sprint");
        await ScanAsync(w, b, "OpenGrep", null, F("og.accepted"), F("og.confirmed", path: "src/C.cs"));

        // Confirmed still counts: it is a current finding, not history.
        var row = Assert.Single((await HistoryAsync(w, "sastSevere")).Rows);
        Assert.Equal("OpenGrep · og.accepted", row.Detail);
        Assert.Equal(HistoryKind.Dismissed, row.Kind);
        Assert.Equal("won't fix", row.Dismissal!.How);
        Assert.Equal(w.Admin.Login, row.Dismissal.By);
        Assert.Equal("internal tool, input is trusted", row.Dismissal.Reason);
    }

    [SkippableFact]
    public async Task A_finding_that_comes_back_is_reopened_with_both_stretches()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha(), c = NewSha(), d = NewSha();
        await ScanAsync(w, a, "OpenGrep", null, F("og.rule"));
        await ScanAsync(w, b, "OpenGrep");
        await ScanAsync(w, c, "OpenGrep", null, F("og.rule"));

        var reopened = Assert.Single((await HistoryAsync(w, "sastSevere")).Rows);
        Assert.Equal(HistoryKind.Reopened, reopened.Kind);
        var earlier = Assert.Single(reopened.Earlier);
        Assert.Equal(a, earlier.From.Sha);
        Assert.Equal(b, earlier.FixedBy!.Sha);
        Assert.Equal(c, reopened.LastSeen.Sha);

        await ScanAsync(w, d, "OpenGrep");
        var fixedAgain = Assert.Single((await HistoryAsync(w, "sastSevere")).Rows);
        Assert.Equal(HistoryKind.Fixed, fixedAgain.Kind);
        Assert.Equal(d, fixedAgain.ResolvedBy!.Sha);
        Assert.Single(fixedAgain.Earlier);
        Assert.Equal(a, fixedAgain.Introduced.Sha);
    }

    [SkippableFact]
    public async Task A_rescan_of_the_same_commit_can_be_the_fix()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var a = NewSha();
        await ScanAsync(w, a, "OpenGrep", null, F("og.rule"));
        // The daily rescan of A: succeeds, reports nothing, auto-closes the row (TFND-272).
        await ScanAsync(w, a, "OpenGrep");

        var row = Assert.Single((await HistoryAsync(w, "sastSevere")).Rows);
        Assert.Equal(HistoryKind.Fixed, row.Kind);
        Assert.True(row.ResolvedByRescan);
        Assert.Equal(a, row.ResolvedBy!.Sha);
        Assert.Equal(a, row.Introduced.Sha);
    }

    [SkippableFact]
    public async Task A_re_rated_finding_moves_band_instead_of_reading_as_fixed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha();
        await ScanAsync(w, a, "OpenGrep", null, F("og.rule", severity: "High"));
        await ScanAsync(w, b, "OpenGrep", null, F("og.rule", severity: "Medium"));

        // Still reported, now Medium: current in sastLow, and nobody's history.
        Assert.Empty((await HistoryAsync(w, "sastSevere")).Rows);
        Assert.Empty((await HistoryAsync(w, "sastLow")).Rows);
    }

    private static async Task SbomAsync(World w, string sha, params SbomComponentDto[] components)
    {
        var r = await w.Http.PostAsJsonAsync("/ingest/sbom", new SbomIngestRequest(
            w.Client, w.Project, null, null, null, "1.0." + sha[..6], sha, "main", null, null, null, "1.5", "syft", "1",
            components, []));
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    private static SbomComponentDto Pkg(string name, string version, params string[] advisories) =>
        new($"pkg:nuget/{name}@{version}", name, version, "library", "MIT",
            advisories.Select(id => new VulnerabilityDto(id, Severity.Medium, id, null, "9.9.9", $"https://osv.dev/{id}", ScannerKind.OsvScanner)).ToList());

    [SkippableFact]
    public async Task A_cve_is_fixed_by_the_version_bump_that_removes_it_not_by_the_one_that_keeps_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha(), c = NewSha(), d = NewSha();

        await SbomAsync(w, a, Pkg("System.Security.Cryptography.Xml", "10.0.11", "CVE-2026-96959"));
        await ReceiptAsync(w, a, "OsvScanner");
        // B bumps the package and the CVE stays: the same finding continuing, not fixed + new.
        await SbomAsync(w, b, Pkg("System.Security.Cryptography.Xml", "10.0.12", "CVE-2026-96959"));
        await ReceiptAsync(w, b, "OsvScanner");
        // C bumps again and the CVE is gone; a second CVE arrives on another package.
        await SbomAsync(w, c, Pkg("System.Security.Cryptography.Xml", "10.0.13"), Pkg("Foo", "1.0.0", "GHSA-aaaa-bbbb-cccc"));
        await ReceiptAsync(w, c, "OsvScanner");
        // D: an SBOM without the second CVE — but no vulnerability scan ran, so its absence proves nothing.
        await SbomAsync(w, d, Pkg("System.Security.Cryptography.Xml", "10.0.13"), Pkg("Foo", "1.0.0"));

        var view = await HistoryAsync(w, "cve");
        var xml = Assert.Single(view.Rows, r => r.Title == "CVE-2026-96959");
        Assert.Equal(HistoryKind.Fixed, xml.Kind);
        Assert.Equal(a, xml.Introduced.Sha);
        Assert.Equal(b, xml.LastSeen.Sha);
        Assert.Equal(c, xml.ResolvedBy!.Sha);
        Assert.Equal("System.Security.Cryptography.Xml 10.0.12", xml.Detail);
        Assert.Equal(Severity.Medium, xml.Severity);

        var foo = Assert.Single(view.Rows, r => r.Title == "GHSA-aaaa-bbbb-cccc");
        Assert.Equal(HistoryKind.NotRescanned, foo.Kind);
        Assert.Equal(c, foo.LastSeen.Sha);
    }

    private const string OsvVulnerable = """
        { "results": [ { "source": { "path": "/w/app.cdx.json", "type": "sbom" }, "packages": [
          { "package": { "name": "Newtonsoft.Json", "version": "12.0.1", "ecosystem": "NuGet" },
            "vulnerabilities": [ { "id": "GHSA-5crp-9r3c-p9vr", "aliases": ["CVE-2024-21907"] } ] } ] } ] }
        """;

    private const string OsvClean = """
        { "results": [ { "source": { "path": "/w/app.cdx.json", "type": "sbom" }, "packages": [
          { "package": { "name": "Newtonsoft.Json", "version": "12.0.1", "ecosystem": "NuGet" } } ] } ] }
        """;

    private static async Task OsvRunAsync(World w, string sha, string raw, DateTimeOffset at)
    {
        var r = await w.Http.PostAsJsonAsync("/ingest/scan-runs", new
        {
            client = w.Client, project = w.Project, version = "1.0." + sha[..6], commitSha = sha, branch = "main",
            receipts = new[]
            {
                new
                {
                    scanner = "OsvScanner", status = "Succeeded", startedAt = at, completedAt = at, findingsCount = 0,
                    toolName = "osv-scanner", rawOutputBase64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(raw)),
                    rawFormat = "osv-json",
                },
            },
        });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    [SkippableFact]
    public async Task A_cve_a_rescan_stops_reporting_is_fixed_on_that_rescan()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var a = NewSha();
        var t0 = DateTimeOffset.UtcNow.AddHours(-2);
        // Day 1 the advisory is reported; day 2's rescan of the unchanged commit no longer reports it.
        await OsvRunAsync(w, a, OsvVulnerable, t0);
        await OsvRunAsync(w, a, OsvClean, t0.AddHours(1));

        var row = Assert.Single((await HistoryAsync(w, "cve")).Rows);
        Assert.Equal("GHSA-5crp-9r3c-p9vr", row.Title);
        Assert.Equal(HistoryKind.Fixed, row.Kind);
        Assert.True(row.ResolvedByRescan);
        Assert.Equal(a, row.ResolvedBy!.Sha);
        Assert.Equal(t0.AddHours(1).ToUnixTimeSeconds(), row.ResolvedAt!.Value.ToUnixTimeSeconds());
        Assert.Equal("Newtonsoft.Json 12.0.1", row.Detail);
    }

    private static async Task TestRunAsync(World w, string sha, params (string Name, TestOutcome Outcome)[] cases)
    {
        var suite = new TestSuiteRequestDto("App.Tests", "App.Tests.CalcTests", cases.Length,
            cases.Count(c => c.Outcome == TestOutcome.Passed), cases.Count(c => c.Outcome == TestOutcome.Failed),
            cases.Count(c => c.Outcome == TestOutcome.Skipped), 0, 5,
            cases.Select(c => new TestCaseRequestDto(c.Name, c.Outcome, 1,
                c.Outcome == TestOutcome.Failed ? "Assert.Equal() Failure\nExpected: 1" : null, null)).ToList());
        var r = await w.Http.PostAsJsonAsync("/ingest/test-results", new TestResultsIngestRequest(
            w.Client, w.Project, null, null, null, "1.0." + sha[..6], sha, "main", null, null, "dotnet test", null,
            0, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow.AddSeconds(-5), DateTimeOffset.UtcNow, [suite]));
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    [SkippableFact]
    public async Task A_failing_test_is_fixed_by_the_commit_that_passed_it_and_skipped_is_not_passed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha(), c = NewSha();
        await TestRunAsync(w, a, ("Adds", TestOutcome.Failed), ("Divides", TestOutcome.Failed), ("Ok", TestOutcome.Passed));
        await TestRunAsync(w, b, ("Adds", TestOutcome.Skipped), ("Ok", TestOutcome.Passed));
        await TestRunAsync(w, c, ("Adds", TestOutcome.Passed), ("Ok", TestOutcome.Passed));

        var view = await HistoryAsync(w, "tests");
        var adds = Assert.Single(view.Rows, r => r.Title == "CalcTests.Adds");
        Assert.Equal(HistoryKind.Fixed, adds.Kind);
        Assert.Equal(a, adds.Introduced.Sha);
        Assert.Equal(c, adds.ResolvedBy!.Sha);   // B only skipped it
        Assert.Equal("Assert.Equal() Failure", adds.Note);
        Assert.Equal("App.Tests", adds.Detail);

        // Divides stopped being run: not passed, so not fixed.
        var divides = Assert.Single(view.Rows, r => r.Title == "CalcTests.Divides");
        Assert.Equal(HistoryKind.NotRescanned, divides.Kind);
        Assert.DoesNotContain(view.Rows, r => r.Title == "CalcTests.Ok");
    }

    [SkippableFact]
    public async Task The_window_marks_findings_introduced_before_it_and_counts_ones_it_no_longer_reaches()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha(), c = NewSha();
        // A (before the window): the long-lived finding, and one gone by B.
        await ScanAsync(w, a, "OpenGrep", null, F("og.long"), F("og.gone", path: "src/Old.cs"));
        await Task.Delay(50);
        var since = DateTimeOffset.UtcNow;
        await Task.Delay(50);
        await ScanAsync(w, b, "OpenGrep", null, F("og.long"));
        await ScanAsync(w, c, "OpenGrep");

        var view = await HistoryAsync(w, "sastSevere", since);
        var row = Assert.Single(view.Rows);
        Assert.Equal("OpenGrep · og.long", row.Detail);
        Assert.True(row.IntroducedBeforeWindow);
        Assert.Equal(a, row.Introduced.Sha);
        Assert.Equal(c, row.ResolvedBy!.Sha);
        Assert.Equal(1, view.OlderCount);   // og.gone: last seen before the window
    }

    [SkippableFact]
    public async Task Licences_and_coverage_have_no_history()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        Assert.False((await HistoryAsync(w, "license")).Supported);
        Assert.False((await HistoryAsync(w, "coverage")).Supported);
        Assert.True((await HistoryAsync(w, "dastSevere")).Supported);
    }

    [SkippableFact]
    public async Task A_finding_under_a_new_identity_in_the_same_file_is_re_identified_not_fixed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha(), c = NewSha();

        // B: the same rule in the same file — the line moved, the code was touched, and the
        // emitter switched to a runner-absolute URI. A new hash; the same finding.
        await ScanAsync(w, a, "OpenGrep", null, F("og.rule", snippet: "var x = Danger();", line: 10));
        await ScanAsync(w, b, "OpenGrep", null,
            F("og.rule", path: "file:///home/runner/work/shop/shop/src/A.cs", snippet: "var x = Danger(1);", line: 14));
        await ScanAsync(w, c, "OpenGrep", null, F("other.rule", path: "src/Z.cs"));

        var rows = (await HistoryAsync(w, "sastSevere")).Rows;

        var moved = Assert.Single(rows, r => r.Kind == HistoryKind.Reidentified);
        Assert.Equal(a, moved.Introduced.Sha);
        Assert.Equal(b, moved.ResolvedBy!.Sha);
        Assert.EndsWith("src/A.cs:14", moved.MovedTo, StringComparison.Ordinal);
        // The new identity is the one C fixed — and it was introduced on A, not B.
        var fixedRow = Assert.Single(rows, r => r.Kind == HistoryKind.Fixed);
        Assert.Equal(a, fixedRow.Introduced.Sha);
        Assert.Equal(1, fixedRow.Lineage);
        Assert.Equal(c, fixedRow.ResolvedBy!.Sha);
        Assert.Equal(b, fixedRow.LastSeen.Sha);
    }

    [SkippableFact]
    public async Task Only_the_unpaired_surplus_of_a_rule_in_a_file_is_fixed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha();

        // A: two of one rule in A.cs, and one in B.cs.
        await ScanAsync(w, a, "OpenGrep", null,
            F("og.rule", snippet: "Danger(top);", line: 10),
            F("og.rule", snippet: "Danger(bottom);", line: 40),
            F("og.rule", path: "src/B.cs", snippet: "Danger(b);"));
        // B: the top one is genuinely fixed, the bottom one moved and changed; B.cs's is fixed and
        // an unrelated new one of the same rule appears in C.cs — another file is never a move.
        await ScanAsync(w, b, "OpenGrep", null,
            F("og.rule", snippet: "Danger(bottom, 2);", line: 42),
            F("og.rule", path: "src/C.cs", snippet: "Danger(c);"));

        var rows = (await HistoryAsync(w, "sastSevere")).Rows;

        var moved = Assert.Single(rows, r => r.Kind == HistoryKind.Reidentified);
        Assert.Equal("src/A.cs:40", moved.Location);
        Assert.Equal("src/A.cs:42", moved.MovedTo);
        var fixedRows = rows.Where(r => r.Kind == HistoryKind.Fixed).Select(r => r.Location).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(["src/A.cs:10", "src/B.cs:10"], fixedRows);
        Assert.All(rows.Where(r => r.Kind == HistoryKind.Fixed), r => Assert.Equal(b, r.ResolvedBy!.Sha));
    }

    [SkippableFact]
    public async Task Findings_posted_without_a_receipt_are_a_scan_but_a_failed_run_is_not()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        string a = NewSha(), b = NewSha(), c = NewSha();

        await ScanAsync(w, a, "OpenGrep", null, F("og.one", path: "src/One.cs"), F("og.two", path: "src/Two.cs"));
        // B: a failed run that still posted part of its output — proves nothing about og.two.
        await ReceiptAsync(w, b, "OpenGrep", status: "Failed");
        await FindingsAsync(w, b, "OpenGrep", null, [F("og.one", path: "src/One.cs")]);
        // C: findings and no receipt at all — the batch is the proof it ran (TFND-155).
        await FindingsAsync(w, c, "OpenGrep", null, [F("og.one", path: "src/One.cs")]);

        var row = Assert.Single((await HistoryAsync(w, "sastSevere")).Rows);
        Assert.Equal("OpenGrep · og.two", row.Detail);
        Assert.Equal(HistoryKind.Fixed, row.Kind);
        Assert.Equal(c, row.ResolvedBy!.Sha);   // not B
    }
}
