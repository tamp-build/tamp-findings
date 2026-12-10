using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Feeds;

// Fetches the CISA Known Exploited Vulnerabilities catalog and upserts
// it into our local cache. The feed is one JSON file refreshed by CISA
// roughly weekly; we sync on startup and then on a daily timer. Caller
// (BackgroundService) drives the loop; this service has no schedule of
// its own so tests can call SyncAsync() deterministically.
//
// TFND-310 (air-gap): the URL comes from configuration (Feeds:Kev:Url, an
// internal mirror or the public one), the feed can be turned off, and an
// instance admin can import the catalog file by hand. The sync and the import
// share one path from the moment they hold a file: both stage it to disk with
// the same cap and hand it to ApplyFileAsync. Moved here from
// Tamp.Findings.Api.Services because the import UI cannot reference the API.
public sealed class KevFeedSyncService(
    IHttpClientFactory httpClientFactory,
    FindingsDbContext db,
    AuditLog audit,
    FeedOptions options,
    FeedStatusService status,
    FeedReadingsCache readings,
    ProjectStatusRefreshQueue statuses,
    ILogger<KevFeedSyncService> log)
{
    // One sync or import at a time per process: the import must not race the daily sync into the
    // same rows, and two staged files would be two copies on the temp volume.
    private static readonly SemaphoreSlim OneAtATime = new(1, 1);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private long MaxBytes => Math.Max(1, options.Kev.MaxFileMegabytes) * 1024L * 1024L;

    public async Task<KevSyncResult> SyncAsync(CancellationToken ct = default)
    {
        if (!options.Kev.Enabled) return new KevSyncResult(false, 0, 0, "the KEV feed is turned off (Feeds:Kev:Enabled)");
        var url = options.Kev.Url;
        if (string.IsNullOrWhiteSpace(url))
            return new KevSyncResult(false, 0, 0, "no URL configured (Feeds:Kev:Url): offline import only");

        await OneAtATime.WaitAsync(ct);
        try
        {
            var wasCurrent = (await status.ReadingsAsync(ct)).Kev.Current;
            var http = httpClientFactory.CreateClient(FeedHttp.ClientName);
            http.Timeout = TimeSpan.FromSeconds(60);

            StagedFeedFile file;
            try
            {
                using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                resp.EnsureSuccessStatusCode();
                await using var body = await resp.Content.ReadAsStreamAsync(ct);
                file = await StagedFeedFile.StageAsync(body, MaxBytes, "kev", ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogWarning(ex, "KEV feed fetch failed; keeping existing cache");
                return new KevSyncResult(false, 0, 0, ex.Message);
            }

            using (file)
            {
                KevSyncResult result;
                try
                {
                    result = await ApplyFileAsync(file, ct);
                }
                catch (JsonException ex)
                {
                    log.LogWarning(ex, "KEV feed was not a KEV catalog; keeping existing cache");
                    return new KevSyncResult(false, 0, 0, "not a KEV catalog: " + ex.Message);
                }
                if (!result.Success)
                {
                    log.LogWarning("KEV feed returned no vulnerabilities");
                    return result;
                }
                audit.RecordSystem(FeedAudit.Synced, AuditClass.Other, ScopeTarget.Instance,
                    subjectKind: FeedAudit.Subject(FeedKeys.Kev),
                    detail: $"{url}: {Describe(result)}, sha256 {file.Sha256[..12]}");
                await db.SaveChangesAsync(ct);
                After(result, wasCurrent);
                log.LogInformation("KEV sync OK — {Inserted} inserted, {Updated} updated",
                    result.Inserted, result.Updated);
                return result;
            }
        }
        finally
        {
            OneAtATime.Release();
        }
    }

    /// <summary>
    /// An instance admin's offline import of a KEV catalog file — the same JSON the sync downloads
    /// (TFND-310). Admin-only, size-capped, audited as a Risk action: it changes what the kevExposure
    /// gate matches against, for every project.
    /// </summary>
    public async Task<Result<KevSyncResult>> ImportAsync(Principal actor, Stream content, string fileName, CancellationToken ct = default)
    {
        if (!actor.Actors.Contains(Actor.Admin))
            return Result<KevSyncResult>.Denied("Only an instance administrator can import a feed file.");
        if (!options.Kev.Enabled)
            return Result<KevSyncResult>.Invalid("The KEV feed is turned off on this instance (Feeds:Kev:Enabled), so an import would not be used.");
        if (!await OneAtATime.WaitAsync(0, ct))
            return Result<KevSyncResult>.Invalid("A KEV sync or import is already running. Try again in a minute.");
        try
        {
            var wasCurrent = (await status.ReadingsAsync(ct)).Kev.Current;
            StagedFeedFile file;
            try
            {
                file = await StagedFeedFile.StageAsync(content, MaxBytes, "kev-import", ct);
            }
            catch (FeedFileTooLargeException ex)
            {
                return Result<KevSyncResult>.Invalid(ex.Message + " Raise Feeds:Kev:MaxFileMegabytes if this really is the catalog.");
            }

            using (file)
            {
                KevSyncResult result;
                try
                {
                    result = await ApplyFileAsync(file, ct);
                }
                catch (JsonException)
                {
                    return Result<KevSyncResult>.Invalid("That is not a KEV catalog: expected the JSON file CISA publishes (known_exploited_vulnerabilities.json).");
                }
                if (!result.Success)
                    return Result<KevSyncResult>.Invalid("That file lists no vulnerabilities, so it was not imported.");

                audit.Record(actor, FeedAudit.Imported, AuditClass.Risk, ScopeTarget.Instance,
                    subjectKind: FeedAudit.Subject(FeedKeys.Kev),
                    detail: $"{Clip(fileName)} ({file.Length:N0} bytes, sha256 {file.Sha256[..12]}): {Describe(result)}");
                await db.SaveChangesAsync(ct);
                After(result, wasCurrent);
                return Result<KevSyncResult>.Ok(result);
            }
        }
        finally
        {
            OneAtATime.Release();
        }
    }

    // TFND-304: a newly listed CVE can fail the kevExposure gate on any project carrying it, and a feed
    // that just became current turns Unknown verdicts back into answers — re-derive every project.
    private void After(KevSyncResult result, bool wasCurrent)
    {
        readings.Invalidate();
        if (result.Inserted > 0 || !wasCurrent) statuses.All();
    }

    private static string Describe(KevSyncResult r) =>
        $"{r.Inserted + r.Updated} entries"
        + (r.CatalogVersion is null ? "" : $" (catalog {r.CatalogVersion})")
        + $", {r.Inserted} new, {r.Updated} updated";

    private static string Clip(string? name) =>
        string.IsNullOrWhiteSpace(name) ? "(unnamed file)" : name.Length > 120 ? name[..120] : name;

    // Parses the staged file and upserts it. Does NOT save — the caller adds its audit entry to the same
    // transaction, so the data and the record of where it came from commit together.
    private async Task<KevSyncResult> ApplyFileAsync(StagedFeedFile file, CancellationToken ct)
    {
        KevCatalogDto? catalog;
        await using (var fs = File.OpenRead(file.Path))
            catalog = await JsonSerializer.DeserializeAsync<KevCatalogDto>(fs, Json, ct);
        if (catalog?.Vulnerabilities is null || catalog.Vulnerabilities.Count == 0)
            return new KevSyncResult(false, 0, 0, "feed empty");

        // Build a lookup of existing rows once; upsert in a single pass.
        // The feed is ~1k rows today, all-in-memory is fine.
        var existing = await db.KevAdvisories.ToDictionaryAsync(x => x.CveId, ct);
        var now = DateTimeOffset.UtcNow;
        var inserted = 0;
        var updated = 0;
        foreach (var v in catalog.Vulnerabilities)
        {
            if (string.IsNullOrWhiteSpace(v.CveId)) continue;
            var dateAdded = ParseDateOnly(v.DateAdded);
            var dueDate = ParseDateOnly(v.DueDate);
            var ransomware = string.Equals(v.KnownRansomwareCampaignUse, "Known", StringComparison.OrdinalIgnoreCase);

            if (existing.TryGetValue(v.CveId, out var row))
            {
                row.VendorProject = v.VendorProject;
                row.Product = v.Product;
                row.VulnerabilityName = v.VulnerabilityName;
                row.DateAdded = dateAdded;
                row.DueDate = dueDate;
                row.ShortDescription = v.ShortDescription;
                row.RequiredAction = v.RequiredAction;
                row.KnownRansomwareCampaignUse = ransomware;
                row.Notes = v.Notes;
                row.LastSyncedAt = now;
                updated++;
            }
            else
            {
                var added = new KevAdvisory
                {
                    CveId = v.CveId,
                    VendorProject = v.VendorProject,
                    Product = v.Product,
                    VulnerabilityName = v.VulnerabilityName,
                    DateAdded = dateAdded,
                    DueDate = dueDate,
                    ShortDescription = v.ShortDescription,
                    RequiredAction = v.RequiredAction,
                    KnownRansomwareCampaignUse = ransomware,
                    Notes = v.Notes,
                    LastSyncedAt = now,
                };
                db.KevAdvisories.Add(added);
                existing[v.CveId] = added;
                inserted++;
            }
        }
        // We deliberately do NOT delete rows missing from the feed.
        // CISA occasionally retires entries (rare but it happens); a
        // dropped row likely means the catalog entry was reclassified,
        // not "this CVE is no longer dangerous." Keeping the historic
        // row lets the dashboard explain the disappearance.
        return new KevSyncResult(true, inserted, updated, null, catalog.CatalogVersion);
    }

    private static DateOnly ParseDateOnly(string? s) =>
        DateOnly.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, out var d) ? d : DateOnly.MinValue;
}

public sealed record KevSyncResult(bool Success, int Inserted, int Updated, string? Error, string? CatalogVersion = null);

// Mirrors the relevant slice of CISA's KEV catalog JSON. Read with the web
// defaults, so field names match case-insensitively ("cveID" -> CveId).
internal sealed class KevCatalogDto
{
    public string? CatalogVersion { get; set; }
    public List<KevCatalogEntryDto>? Vulnerabilities { get; set; }
}

internal sealed class KevCatalogEntryDto
{
    public string? CveId { get; set; }
    public string? VendorProject { get; set; }
    public string? Product { get; set; }
    public string? VulnerabilityName { get; set; }
    public string? DateAdded { get; set; }
    public string? ShortDescription { get; set; }
    public string? RequiredAction { get; set; }
    public string? DueDate { get; set; }
    public string? KnownRansomwareCampaignUse { get; set; }
    public string? Notes { get; set; }
}

/// <summary>The named HttpClient every outbound feed and registry call goes through.</summary>
public static class FeedHttp
{
    public const string ClientName = "registries";
}
