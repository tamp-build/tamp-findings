using System.IO.Compression;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Api.Services;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Feeds;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-310: the advisory feeds on an air-gapped instance — mirror URLs, the off switch, the admin's
/// offline import, and the gates that depend on them — through the real host and database.
///
/// The fixture's host is a normally syncing instance (DatabaseFixture.SeedCurrentFeeds). Every test
/// that needs a feed off, a mirror URL or a small cap builds its own host from it and disposes it, so
/// that host's sync workers stop with the test.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class FeedAirGapIntegrationTests
{
    private readonly DatabaseFixture _fx;
    public FeedAirGapIntegrationTests(DatabaseFixture fx) => _fx = fx;

    private WebApplicationFactory<Program> Host(Dictionary<string, string> settings, HttpMessageHandler? registries = null) =>
        _fx.Factory!.WithWebHostBuilder(b =>
        {
            foreach (var (k, v) in settings) b.UseSetting(k, v);
            if (registries is not null)
                b.ConfigureTestServices(s => s.AddHttpClient(FeedHttp.ClientName).ConfigurePrimaryHttpMessageHandler(() => registries));
        });

    private static string Tag() => Guid.NewGuid().ToString("N")[..10];

    // ---- gates ---------------------------------------------------------------------------------

    /// <summary>A project whose latest build has an SCA scan, one non-KEV CVE (or a KEV one) and a clean SBOM.</summary>
    private static async Task<Guid> ProjectAsync(IServiceProvider sp, string? kevCve = null)
    {
        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        var (_, project) = await AppCovSeed.ClientProjectAsync(db, "feed-gate");
        var gates = new ProjectGatesConfig();
        gates.Gates[GateKeys.KevExposure] = new GateConfig { Enabled = true, Threshold = 0 };
        gates.Gates[GateKeys.UnauthorizedComponent] = new GateConfig { Enabled = true, Threshold = 0 };
        (await db.Projects.FindAsync(project.Id))!.GatesConfig = gates;
        var cv = await AppCovSeed.BuildAsync(db, project.Id);
        var snap = new SbomSnapshot { ComponentVersionId = cv.Id, IngestedAt = DateTimeOffset.UtcNow };
        db.SbomSnapshots.Add(snap);
        var comp = new SbomComponent { SbomSnapshotId = snap.Id, Purl = $"pkg:npm/feed-gate-{Tag()}@1.0.0", Name = "x", Version = "1.0.0", License = "MIT" };
        db.SbomComponents.Add(comp);
        db.Vulnerabilities.Add(new Vulnerability { SbomComponentId = comp.Id, AdvisoryId = kevCve ?? $"CVE-2096-{Tag()}", Severity = Severity.Low });
        if (kevCve is not null) db.KevAdvisories.Add(new KevAdvisory { CveId = kevCve });
        db.ScanRunReceipts.Add(new ScanRunReceipt { ComponentVersionId = cv.Id, Scanner = ScannerKind.OsvScanner, Status = ScanRunStatus.Succeeded, StartedAt = DateTimeOffset.UtcNow, CompletedAt = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();
        return project.Id;
    }

    private static async Task<(GateResult Kev, GateResult Banned)> GatesAsync(IServiceProvider sp, Guid projectId)
    {
        var (status, r) = await sp.GetRequiredService<GateDecisionService>().ForLatestAsync(projectId);
        Assert.Equal(GateDecisionStatus.Ok, status);
        return (r!.Evaluation.Results.Single(x => x.Key == GateKeys.KevExposure),
                r.Evaluation.Results.Single(x => x.Key == GateKeys.UnauthorizedComponent));
    }

    [SkippableFact]
    public async Task On_a_normally_syncing_instance_both_gates_pass_exactly_as_before()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var id = await ProjectAsync(scope.ServiceProvider);
        var (kev, banned) = await GatesAsync(scope.ServiceProvider, id);

        Assert.Equal(GateVerdict.Pass, kev.Verdict);
        Assert.Equal("0 KEV-listed CVEs", kev.Observed);
        Assert.Equal(GateVerdict.Pass, banned.Verdict);
        Assert.Equal("0 unauthorized components", banned.Observed);
    }

    [SkippableFact]
    public async Task With_the_feeds_turned_off_a_clean_build_reads_unknown_and_a_kev_match_still_fails()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await using var host = Host(new() { ["Feeds:Kev:Enabled"] = "false", ["Feeds:MaliciousPackages:Enabled"] = "false" });
        using var scope = host.Services.CreateScope();

        var clean = await ProjectAsync(scope.ServiceProvider);
        var (kev, banned) = await GatesAsync(scope.ServiceProvider, clean);
        Assert.Equal(GateVerdict.Unknown, kev.Verdict);
        Assert.Contains("the KEV feed is turned off on this instance", kev.Reason);
        Assert.Equal(GateVerdict.Unknown, banned.Verdict);
        Assert.Contains("malicious-package feed is turned off", banned.Reason);

        using var scope2 = host.Services.CreateScope();
        var exposed = await ProjectAsync(scope2.ServiceProvider, kevCve: $"CVE-2095-{Tag()}");
        Assert.Equal(GateVerdict.Fail, (await GatesAsync(scope2.ServiceProvider, exposed)).Kev.Verdict);
    }

    [SkippableFact]
    public async Task Feed_status_names_the_configured_urls_and_the_state()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await using var host = Host(new()
        {
            ["Feeds:Kev:Enabled"] = "false",
            ["Feeds:Enrichment:NpmRegistryUrl"] = "https://npm.mirror.test",
            ["Feeds:Enrichment:NuGetSearchUrl"] = "",
        });
        using var scope = host.Services.CreateScope();
        var all = await scope.ServiceProvider.GetRequiredService<FeedStatusService>().StatusAsync();

        var kev = all.Single(f => f.Key == FeedKeys.Kev);
        Assert.False(kev.Enabled);
        Assert.False(kev.Reading!.Current);
        Assert.NotNull(kev.LastSuccessAt);   // the fixture's row — data present, feed still off

        var mal = all.Single(f => f.Key == FeedKeys.MaliciousPackages);
        Assert.True(mal.Enabled);
        Assert.False(mal.AutoSync);           // the fixture blanks the URL: import only
        Assert.True(mal.Reading!.Current);    // the fixture's feed.synced entries
        Assert.Equal(FeedKeys.MaliciousEcosystems, mal.Parts.Select(p => p.Name));
        Assert.All(mal.Sources, s => Assert.Null(s.Url));

        var enrich = all.Single(f => f.Key == FeedKeys.Enrichment);
        Assert.Null(enrich.Reading);
        Assert.Equal("https://npm.mirror.test", enrich.Sources.Single(s => s.Label == "npm registry").Url);
        Assert.Null(enrich.Sources.Single(s => s.Label == "NuGet search").Url);
    }

    // ---- sync from a mirror --------------------------------------------------------------------

    private sealed class MirrorHandler(Func<string, HttpResponseMessage?> answer) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var url = request.RequestUri!.ToString();
            lock (Requests) Requests.Add(url);
            return Task.FromResult(answer(url) ?? new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private static string KevJson(params string[] cves) =>
        "{\"catalogVersion\":\"2026.12.01\",\"dateReleased\":\"2026-12-01T00:00:00Z\",\"vulnerabilities\":["
        + string.Join(",", cves.Select(c => $$"""{"cveID":"{{c}}","vendorProject":"v","product":"p","vulnerabilityName":"n","dateAdded":"2026-11-30","shortDescription":"d","requiredAction":"a","dueDate":"2026-12-21","knownRansomwareCampaignUse":"Known","notes":""}"""))
        + "]}";

    private static byte[] OsvZip(string eco, params (string Id, string Name)[] advisories)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (id, name) in advisories)
            {
                var e = zip.CreateEntry($"{id}.json");
                using var w = new StreamWriter(e.Open());
                w.Write($$"""{"id":"{{id}}","summary":"Malicious code in {{name}}","affected":[{"package":{"name":"{{name}}","ecosystem":"{{eco}}"},"versions":["1.0.0"]}]}""");
            }
            // Not a MAL advisory: ignored, as the sync always did.
            using var g = new StreamWriter(zip.CreateEntry("GHSA-xxxx.json").Open());
            g.Write("""{"id":"GHSA-xxxx"}""");
        }
        return ms.ToArray();
    }

    [SkippableFact]
    public async Task The_sync_fetches_from_the_configured_mirrors_and_records_each_success()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var cve = $"CVE-2094-{Tag()}";
        var nugetPkg = $"Feed.Mirror.{Tag()}";
        var npmPkg = $"feed-mirror-{Tag()}";
        var handler = new MirrorHandler(url => url switch
        {
            "https://kev.mirror.test/kev.json" => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(KevJson(cve)) },
            "https://osv.mirror.test/root/NuGet/all.zip" => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(OsvZip("NuGet", ($"MAL-2094-{Tag()}", nugetPkg))) },
            "https://osv.mirror.test/root/npm/all.zip" => new HttpResponseMessage(HttpStatusCode.NotModified),
            _ => null,
        });
        await using var host = Host(new()
        {
            ["Feeds:Kev:Url"] = "https://kev.mirror.test/kev.json",
            ["Feeds:MaliciousPackages:BaseUrl"] = "https://osv.mirror.test/root/",
        }, handler);
        using var scope = host.Services.CreateScope();
        var sp = scope.ServiceProvider;

        var kev = await sp.GetRequiredService<KevFeedSyncService>().SyncAsync();
        Assert.True(kev.Success, kev.Error);
        Assert.Equal("2026.12.01", kev.CatalogVersion);

        var mal = await sp.GetRequiredService<MaliciousPackageFeedSyncService>().SyncAsync();
        Assert.Empty(mal.Errors);
        Assert.Equal(1, mal.Skipped);   // npm: 304

        // No request left the mirrors — the whole point of an air-gapped install.
        Assert.All(handler.Requests, u => Assert.True(u.StartsWith("https://kev.mirror.test/", StringComparison.Ordinal)
            || u.StartsWith("https://osv.mirror.test/", StringComparison.Ordinal), u));

        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        var row = await db.KevAdvisories.AsNoTracking().SingleAsync(k => k.CveId == cve);
        Assert.True(row.KnownRansomwareCampaignUse);
        Assert.Equal(new DateOnly(2026, 11, 30), row.DateAdded);
        Assert.True(await db.BannedComponents.AnyAsync(b => b.Purl == $"pkg:nuget/{nugetPkg.ToLowerInvariant()}" && b.Source == FeedKeys.MaliciousPackages));

        var since = DateTimeOffset.UtcNow.AddMinutes(-5);
        var synced = await db.AuditEntries.AsNoTracking()
            .Where(a => a.Action == FeedAudit.Synced && a.At >= since && a.ActorLogin == "system" && a.Detail!.Contains("mirror.test"))
            .Select(a => a.SubjectKind).ToListAsync();
        Assert.Contains("feed:kev", synced);
        Assert.Contains("feed:osv-malicious:NuGet", synced);
        Assert.Contains("feed:osv-malicious:npm", synced);   // a 304 is a successful check
    }

    [SkippableFact]
    public async Task A_failed_fetch_keeps_the_data_and_records_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var handler = new MirrorHandler(url => url.EndsWith("kev.json", StringComparison.Ordinal)
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>proxy login</html>") }
            : null);
        await using var host = Host(new()
        {
            ["Feeds:Kev:Url"] = "https://broken.mirror.test/kev.json",
            ["Feeds:MaliciousPackages:BaseUrl"] = "https://broken.mirror.test",
        }, handler);
        using var scope = host.Services.CreateScope();
        var sp = scope.ServiceProvider;

        var kev = await sp.GetRequiredService<KevFeedSyncService>().SyncAsync();
        Assert.False(kev.Success);
        Assert.StartsWith("not a KEV catalog", kev.Error);

        var mal = await sp.GetRequiredService<MaliciousPackageFeedSyncService>().SyncAsync();
        Assert.Equal(2, mal.Errors.Count);   // 404 for both archives

        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        Assert.False(await db.AuditEntries.AnyAsync(a => a.Action == FeedAudit.Synced && a.Detail!.Contains("broken.mirror.test")));
    }

    [SkippableFact]
    public async Task Offline_and_disabled_feeds_make_no_outbound_call()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var handler = new MirrorHandler(_ => null);
        await using var host = Host(new() { ["Feeds:Kev:Enabled"] = "false" }, handler);
        using var scope = host.Services.CreateScope();
        var sp = scope.ServiceProvider;

        var kev = await sp.GetRequiredService<KevFeedSyncService>().SyncAsync();
        Assert.Contains("turned off", kev.Error);
        var mal = await sp.GetRequiredService<MaliciousPackageFeedSyncService>().SyncAsync();   // fixture: no URL
        Assert.Contains("offline import only", mal.Errors.Single());
        Assert.Empty(handler.Requests);

        // The hosted workers do not even start a timer.
        await host.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<KevFeedSyncWorker>().Single().StartAsync(CancellationToken.None);
        Assert.Empty(handler.Requests);
    }

    // ---- offline import ------------------------------------------------------------------------

    private async Task<AppCovSeed.Actors> ActorsAsync(IServiceProvider sp) =>
        await AppCovSeed.UsersAsync(sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>());

    private static MemoryStream Text(string s) => new(Encoding.UTF8.GetBytes(s));

    [SkippableFact]
    public async Task An_admin_imports_a_kev_catalog_through_the_sync_path_and_it_is_audited()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var sp = scope.ServiceProvider;
        var who = await ActorsAsync(sp);
        var svc = sp.GetRequiredService<KevFeedSyncService>();
        var cves = new[] { $"CVE-2093-{Tag()}", $"CVE-2093-{Tag()}" };

        var denied = await svc.ImportAsync(who.InfoSec, Text(KevJson(cves)), "kev.json");
        Assert.True(denied.WasDenied);

        var ok = await svc.ImportAsync(who.Admin, Text(KevJson(cves)), "known_exploited_vulnerabilities.json");
        Assert.True(ok.Success, ok.Error);
        Assert.Equal(2, ok.Value!.Inserted);

        var again = await svc.ImportAsync(who.Admin, Text(KevJson(cves)), "known_exploited_vulnerabilities.json");
        Assert.Equal(2, again.Value!.Updated);

        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        Assert.Equal(2, await db.KevAdvisories.CountAsync(k => cves.Contains(k.CveId)));
        var entry = await db.AuditEntries.AsNoTracking()
            .Where(a => a.Action == FeedAudit.Imported && a.ActorLogin == who.Admin.Login).OrderByDescending(a => a.At).FirstAsync();
        Assert.Equal(AuditClass.Risk, entry.Class);
        Assert.Equal("feed:kev", entry.SubjectKind);
        Assert.Contains("known_exploited_vulnerabilities.json", entry.Detail);
        Assert.Contains("catalog 2026.12.01", entry.Detail);
        Assert.Contains("sha256", entry.Detail);
    }

    [SkippableFact]
    public async Task A_kev_import_refuses_what_is_not_a_catalog()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var sp = scope.ServiceProvider;
        var who = await ActorsAsync(sp);
        var svc = sp.GetRequiredService<KevFeedSyncService>();

        Assert.Contains("not a KEV catalog", (await svc.ImportAsync(who.Admin, Text("PK\u0003\u0004 not json"), "x.zip")).Error);
        Assert.Contains("lists no vulnerabilities", (await svc.ImportAsync(who.Admin, Text("""{"vulnerabilities":[]}"""), "empty.json")).Error);
    }

    [SkippableFact]
    public async Task A_kev_import_respects_the_size_cap_and_the_off_switch()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        await using (var host = Host(new() { ["Feeds:Kev:MaxFileMegabytes"] = "1" }))
        {
            using var scope = host.Services.CreateScope();
            var who = await ActorsAsync(scope.ServiceProvider);
            var big = new MemoryStream(new byte[(1024 * 1024) + 10]);
            var r = await scope.ServiceProvider.GetRequiredService<KevFeedSyncService>().ImportAsync(who.Admin, big, "big.json");
            Assert.False(r.Success);
            Assert.Contains("1 MB limit", r.Error);
        }
        await using (var host = Host(new() { ["Feeds:Kev:Enabled"] = "false" }))
        {
            using var scope = host.Services.CreateScope();
            var who = await ActorsAsync(scope.ServiceProvider);
            var r = await scope.ServiceProvider.GetRequiredService<KevFeedSyncService>().ImportAsync(who.Admin, Text(KevJson("CVE-1-1")), "kev.json");
            Assert.Contains("turned off", r.Error);
        }
    }

    [SkippableFact]
    public async Task An_admin_imports_an_osv_archive_for_one_ecosystem()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var sp = scope.ServiceProvider;
        var who = await ActorsAsync(sp);
        var svc = sp.GetRequiredService<MaliciousPackageFeedSyncService>();
        var pkg = $"feed-import-{Tag()}";
        var id = $"MAL-2093-{Tag()}";

        var denied = await svc.ImportAsync(who.Lead, "npm", new MemoryStream(OsvZip("npm", (id, pkg))), "all.zip");
        Assert.True(denied.WasDenied);

        var ok = await svc.ImportAsync(who.Admin, "NPM", new MemoryStream(OsvZip("npm", (id, pkg))), "all.zip");
        Assert.True(ok.Success, ok.Error);
        Assert.Equal(new MaliciousPackageFeedSyncService.ArchiveResult("npm", 1, 1, 0, 0), ok.Value);

        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        var row = await db.BannedComponents.AsNoTracking().SingleAsync(b => b.Purl == $"pkg:npm/{pkg}");
        Assert.Equal(BannedComponentKind.Malicious, row.Kind);
        Assert.Equal(["1.0.0"], row.Versions);
        var entry = await db.AuditEntries.AsNoTracking()
            .Where(a => a.Action == FeedAudit.Imported && a.ActorLogin == who.Admin.Login).SingleAsync();
        Assert.Equal("feed:osv-malicious:npm", entry.SubjectKind);
        Assert.Equal(AuditClass.Risk, entry.Class);
    }

    [SkippableFact]
    public async Task An_osv_import_refuses_the_wrong_file()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var sp = scope.ServiceProvider;
        var who = await ActorsAsync(sp);
        var svc = sp.GetRequiredService<MaliciousPackageFeedSyncService>();

        // NuGet's archive offered as npm: nothing for npm in it, so it is not recorded as an npm import.
        var wrong = await svc.ImportAsync(who.Admin, "npm", new MemoryStream(OsvZip("NuGet", ($"MAL-2092-{Tag()}", "Some.Pkg"))), "all.zip");
        Assert.Contains("no MAL-* advisories for npm", wrong.Error);

        Assert.Contains("not an OSV all.zip", (await svc.ImportAsync(who.Admin, "npm", Text("not a zip"), "all.zip")).Error);
        Assert.Contains("must be one of", (await svc.ImportAsync(who.Admin, "PyPI", Text("x"), "all.zip")).Error);

        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        Assert.False(await db.AuditEntries.AnyAsync(a => a.Action == FeedAudit.Imported && a.ActorLogin == who.Admin.Login));
    }

    [SkippableFact]
    public async Task An_oversized_advisory_entry_is_skipped_not_parsed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var sp = scope.ServiceProvider;
        var who = await ActorsAsync(sp);
        var pkg = $"feed-big-{Tag()}";

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var w = new StreamWriter(zip.CreateEntry($"MAL-2091-{Tag()}.json").Open()))
                w.Write("{\"id\":\"MAL-2091-a\",\"affected\":[{\"package\":{\"name\":\"" + pkg + "\",\"ecosystem\":\"npm\"}}]}");
            using (var w = new StreamWriter(zip.CreateEntry("MAL-2091-huge.json").Open()))
                w.Write(new string(' ', 5 * 1024 * 1024) + "{}");
        }
        ms.Position = 0;
        var r = await sp.GetRequiredService<MaliciousPackageFeedSyncService>().ImportAsync(who.Admin, "npm", ms, "all.zip");
        Assert.True(r.Success, r.Error);
        Assert.Equal(1, r.Value!.Oversized);
        Assert.Equal(1, r.Value.Found);
    }

    // ---- registry enrichment -------------------------------------------------------------------

    private static async Task<Guid> SnapshotAsync(IServiceProvider sp)
    {
        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        var (_, project) = await AppCovSeed.ClientProjectAsync(db, "feed-enrich");
        var cv = await AppCovSeed.BuildAsync(db, project.Id);
        var snap = new SbomSnapshot { ComponentVersionId = cv.Id, IngestedAt = DateTimeOffset.UtcNow };
        db.SbomSnapshots.Add(snap);
        db.SbomComponents.AddRange(
            new SbomComponent { SbomSnapshotId = snap.Id, Purl = "pkg:npm/left-pad@1.0.0", Name = "left-pad", Version = "1.0.0" },
            new SbomComponent { SbomSnapshotId = snap.Id, Purl = "pkg:nuget/Some.Pkg@1.0.0", Name = "Some.Pkg", Version = "1.0.0" });
        await db.SaveChangesAsync();
        return snap.Id;
    }

    [SkippableFact]
    public async Task Enrichment_turned_off_skips_everything_and_calls_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var handler = new MirrorHandler(_ => null);
        await using var host = Host(new() { ["Feeds:Enrichment:Enabled"] = "false" }, handler);
        using var scope = host.Services.CreateScope();
        var snap = await SnapshotAsync(scope.ServiceProvider);

        var r = await scope.ServiceProvider.GetRequiredService<SbomEnrichmentService>().EnrichAsync(snap, CancellationToken.None);
        Assert.True(r.Disabled);
        Assert.Equal(2, r.Skipped);
        Assert.Equal(0, r.Checked);
        Assert.Empty(handler.Requests);
    }

    [SkippableFact]
    public async Task Enrichment_uses_the_configured_mirror_and_skips_an_ecosystem_with_no_url()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var handler = new MirrorHandler(url => url == "https://npm.mirror.test/left-pad"
            ? new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"dist-tags":{"latest":"1.3.0"},"time":{"1.3.0":"2023-01-02T00:00:00Z"},"versions":{"1.3.0":{"license":"MIT"}}}"""),
            }
            : null);
        await using var host = Host(new()
        {
            ["Feeds:Enrichment:NpmRegistryUrl"] = "https://npm.mirror.test/",
            ["Feeds:Enrichment:NuGetSearchUrl"] = "",
        }, handler);
        using var scope = host.Services.CreateScope();
        var snap = await SnapshotAsync(scope.ServiceProvider);

        var r = await scope.ServiceProvider.GetRequiredService<SbomEnrichmentService>().EnrichAsync(snap, CancellationToken.None);
        Assert.Equal(1, r.Checked);
        Assert.Equal(1, r.Skipped);   // NuGet: no URL
        Assert.Equal(1, r.Updated);
        Assert.Equal(["https://npm.mirror.test/left-pad"], handler.Requests);
    }
}
