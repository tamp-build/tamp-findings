using System.IO.Compression;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Feeds;

// Pulls known-malicious packages from OSV (the OpenSSF malicious-packages corpus is published there as
// MAL-* advisories) into the unauthorized-component list (CM-8(3), TFND-211). Per-ecosystem all.zip
// archives are streamed to a temp file (npm is ~200 MB) and only the MAL-* entries are parsed. A
// conditional GET (ETag) skips an unchanged archive. Failures keep the existing list: a feed outage
// must never empty the denylist.
//
// TFND-310 (air-gap): the bucket root comes from configuration (Feeds:MaliciousPackages:BaseUrl), the
// feed can be turned off, and an instance admin can import an ecosystem's all.zip by hand. From the
// moment either holds a staged file they share ApplyArchiveAsync — the same batched parse and upsert —
// and each success is recorded as an audit entry per ecosystem, which is what FeedStatusService reads
// to decide whether the unauthorizedComponent gate may pass. Moved here from Tamp.Findings.Api.Services
// because the import UI cannot reference the API.
public sealed class MaliciousPackageFeedSyncService(
    IHttpClientFactory httpClientFactory,
    FindingsDbContext db,
    AuditLog audit,
    FeedOptions options,
    FeedStatusService status,
    FeedReadingsCache readings,
    ProjectStatusRefreshQueue statuses,
    ILogger<MaliciousPackageFeedSyncService> log)
{
    public const string Source = FeedKeys.MaliciousPackages;
    public static IReadOnlyList<string> Ecosystems => FeedKeys.MaliciousEcosystems;
    private const int BatchSize = 2000;

    /// <summary>
    /// One OSV advisory is a few KB. An entry claiming more than this is skipped rather than parsed,
    /// so a crafted archive cannot make the parser hold a huge document in memory.
    /// </summary>
    internal const int MaxEntryBytes = 4 * 1024 * 1024;

    // ETag per archive URL, process-local: a restart simply re-downloads once.
    private static readonly Dictionary<string, string> ETags = new();

    // One sync or import at a time per process: each stages an archive of up to MaxFileMegabytes on the
    // temp volume, and two of them would also race each other into the same rows.
    private static readonly SemaphoreSlim OneAtATime = new(1, 1);

    private long MaxBytes => Math.Max(1, options.MaliciousPackages.MaxFileMegabytes) * 1024L * 1024L;

    public sealed record SyncResult(int Ecosystems, int Inserted, int Updated, int Skipped, IReadOnlyList<string> Errors);

    /// <summary>What one archive held for its ecosystem, and what changed.</summary>
    public sealed record ArchiveResult(string Ecosystem, int Found, int Inserted, int Updated, int Oversized);

    public async Task<SyncResult> SyncAsync(CancellationToken ct = default)
    {
        if (!options.MaliciousPackages.Enabled)
            return new SyncResult(0, 0, 0, 0, ["the malicious-package feed is turned off (Feeds:MaliciousPackages:Enabled)"]);
        if (string.IsNullOrWhiteSpace(options.MaliciousPackages.BaseUrl))
            return new SyncResult(0, 0, 0, 0, ["no URL configured (Feeds:MaliciousPackages:BaseUrl): offline import only"]);

        await OneAtATime.WaitAsync(ct);
        try
        {
            var wasCurrent = (await status.ReadingsAsync(ct)).MaliciousPackages.Current;
            int inserted = 0, updated = 0, skipped = 0;
            var errors = new List<string>();
            foreach (var eco in Ecosystems)
            {
                try
                {
                    var (i, u, notModified) = await SyncEcosystemAsync(eco, ct);
                    inserted += i; updated += u;
                    if (notModified) skipped++;
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    log.LogWarning(ex, "malicious-package sync failed for {Eco}; keeping existing entries", eco);
                    errors.Add($"{eco}: {ex.Message}");
                    db.ChangeTracker.Clear();
                }
            }
            // TFND-304: the banned-component gate reads this list, for every project — and a feed that
            // just became current turns its Unknown verdicts back into answers.
            readings.Invalidate();
            if (inserted + updated > 0 || !wasCurrent) statuses.All();
            return new SyncResult(Ecosystems.Count, inserted, updated, skipped, errors);
        }
        finally
        {
            OneAtATime.Release();
        }
    }

    private async Task<(int Inserted, int Updated, bool NotModified)> SyncEcosystemAsync(string eco, CancellationToken ct)
    {
        var url = options.MaliciousPackages.ArchiveUrl(eco)!;
        var http = httpClientFactory.CreateClient(FeedHttp.ClientName);
        http.Timeout = TimeSpan.FromMinutes(10);
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (ETags.TryGetValue(url, out var etag)) req.Headers.TryAddWithoutValidation("If-None-Match", etag);
        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        if (resp.StatusCode == System.Net.HttpStatusCode.NotModified)
        {
            // Unchanged since our last download — a successful check, and the evidence the feed is current.
            Record(null, eco, $"{url}: not modified since the last sync");
            await db.SaveChangesAsync(ct);
            return (0, 0, true);
        }
        resp.EnsureSuccessStatusCode();

        await using var body = await resp.Content.ReadAsStreamAsync(ct);
        using var file = await StagedFeedFile.StageAsync(body, MaxBytes, $"osv-{eco}", ct);
        var r = await ApplyArchiveAsync(file, eco, ct);

        if (resp.Headers.ETag is { } tag) ETags[url] = tag.ToString();
        Record(null, eco, $"{url}: {Describe(r)}, sha256 {file.Sha256[..12]}");
        await db.SaveChangesAsync(ct);
        log.LogInformation("malicious-package sync {Eco}: {Found} entries, {Ins} new, {Upd} updated", eco, r.Found, r.Inserted, r.Updated);
        return (r.Inserted, r.Updated, false);
    }

    /// <summary>
    /// An instance admin's offline import of one ecosystem's OSV <c>all.zip</c> — the same archive the
    /// sync downloads (TFND-310). Admin-only, size-capped, audited as a Risk action: it changes the
    /// unauthorized-component list every project's SBOM is judged against.
    /// </summary>
    public async Task<Result<ArchiveResult>> ImportAsync(
        Principal actor, string ecosystem, Stream content, string fileName, CancellationToken ct = default)
    {
        if (!actor.Actors.Contains(Actor.Admin))
            return Result<ArchiveResult>.Denied("Only an instance administrator can import a feed file.");
        if (!options.MaliciousPackages.Enabled)
            return Result<ArchiveResult>.Invalid("The malicious-package feed is turned off on this instance (Feeds:MaliciousPackages:Enabled), so an import would not be used.");
        var eco = Ecosystems.FirstOrDefault(e => string.Equals(e, ecosystem, StringComparison.OrdinalIgnoreCase));
        if (eco is null)
            return Result<ArchiveResult>.Invalid($"The ecosystem must be one of {string.Join(", ", Ecosystems)}.");
        if (!await OneAtATime.WaitAsync(0, ct))
            return Result<ArchiveResult>.Invalid("A malicious-package sync or import is already running. Try again in a few minutes.");
        try
        {
            var wasCurrent = (await status.ReadingsAsync(ct)).MaliciousPackages.Current;
            StagedFeedFile file;
            try
            {
                file = await StagedFeedFile.StageAsync(content, MaxBytes, $"osv-import-{eco}", ct);
            }
            catch (FeedFileTooLargeException ex)
            {
                return Result<ArchiveResult>.Invalid(ex.Message + " Raise Feeds:MaliciousPackages:MaxFileMegabytes if this really is the archive.");
            }

            using (file)
            {
                ArchiveResult r;
                try
                {
                    r = await ApplyArchiveAsync(file, eco, ct);
                }
                catch (Exception ex) when (ex is InvalidDataException or JsonException)
                {
                    db.ChangeTracker.Clear();
                    return Result<ArchiveResult>.Invalid($"That is not an OSV all.zip archive: {ex.Message}");
                }
                // A file with nothing for this ecosystem is almost certainly the wrong file (the other
                // ecosystem's archive, or a vulnerability-only export). Recording it as a success would
                // tell the gate a feed is current that nothing was ever loaded into.
                if (r.Found == 0)
                    return Result<ArchiveResult>.Invalid($"That archive holds no MAL-* advisories for {eco}, so it was not recorded as an import. Is it the {eco}/all.zip file?");

                Record(actor, eco, $"{Clip(fileName)} ({file.Length:N0} bytes, sha256 {file.Sha256[..12]}): {Describe(r)}");
                await db.SaveChangesAsync(ct);
                readings.Invalidate();
                if (r.Inserted + r.Updated > 0 || !wasCurrent) statuses.All();
                return Result<ArchiveResult>.Ok(r);
            }
        }
        finally
        {
            OneAtATime.Release();
        }
    }

    private void Record(Principal? actor, string eco, string detail)
    {
        var subject = FeedAudit.Subject(FeedKeys.MaliciousPackages, eco);
        if (actor is null)
            audit.RecordSystem(FeedAudit.Synced, AuditClass.Other, ScopeTarget.Instance, subjectKind: subject, detail: detail);
        else
            audit.Record(actor, FeedAudit.Imported, AuditClass.Risk, ScopeTarget.Instance, subjectKind: subject, detail: detail);
    }

    private static string Describe(ArchiveResult r) =>
        $"{r.Found} entries, {r.Inserted} new, {r.Updated} updated"
        + (r.Oversized > 0 ? $", {r.Oversized} oversized skipped" : "");

    private static string Clip(string? name) =>
        string.IsNullOrWhiteSpace(name) ? "(unnamed file)" : name.Length > 120 ? name[..120] : name;

    // The one path from a staged archive to the list. Bounded batches: the npm corpus is ~220k entries,
    // so parse -> upsert -> clear the change tracker every BatchSize rather than holding everything in
    // memory under the pod limit.
    private async Task<ArchiveResult> ApplyArchiveAsync(StagedFeedFile file, string eco, CancellationToken ct)
    {
        int found = 0, ins = 0, upd = 0, oversized = 0;
        var batch = new List<MalEntry>(BatchSize);
        async Task FlushAsync()
        {
            if (batch.Count == 0) return;
            var (i, u) = await UpsertAsync(batch, ct);
            ins += i; upd += u; found += batch.Count;
            batch.Clear();
            db.ChangeTracker.Clear();
        }

        using (var zip = ZipFile.OpenRead(file.Path))
        {
            foreach (var entry in zip.Entries.Where(e => e.Name.StartsWith("MAL-", StringComparison.Ordinal)))
            {
                if (entry.Length > MaxEntryBytes)
                {
                    oversized++;
                    continue;
                }
                await using var s = entry.Open();
                using var doc = await JsonDocument.ParseAsync(s, cancellationToken: ct);
                batch.AddRange(Parse(doc.RootElement, eco));
                if (batch.Count >= BatchSize) await FlushAsync();
            }
        }
        await FlushAsync();
        return new ArchiveResult(eco, found, ins, upd, oversized);
    }

    public sealed record MalEntry(string Purl, List<string> Versions, string Id, string? Summary);

    // One OSV advisory yields one entry per affected package of this ecosystem.
    public static IEnumerable<MalEntry> Parse(JsonElement root, string eco)
    {
        var id = root.TryGetProperty("id", out var idEl) ? idEl.GetString() : null;
        if (id is null || !id.StartsWith("MAL-", StringComparison.Ordinal)) yield break;
        var summary = root.TryGetProperty("summary", out var sEl) ? sEl.GetString() : null;
        if (!root.TryGetProperty("affected", out var affected) || affected.ValueKind != JsonValueKind.Array) yield break;

        foreach (var a in affected.EnumerateArray())
        {
            if (!a.TryGetProperty("package", out var pkg)) continue;
            var pkgEco = pkg.TryGetProperty("ecosystem", out var e) ? e.GetString() : null;
            if (!string.Equals(pkgEco, eco, StringComparison.OrdinalIgnoreCase)) continue;

            var purl = pkg.TryGetProperty("purl", out var pEl) ? pEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(purl) && pkg.TryGetProperty("name", out var n) && n.GetString() is { Length: > 0 } name)
                purl = "pkg:" + eco.ToLowerInvariant() + "/" + name;
            var key = BannedComponentMatcher.Key(purl);
            if (key is null) continue;

            // An explicit version list narrows the ban. With no list, the whole package is the problem
            // for a MAL advisory, so every version is banned.
            var versions = a.TryGetProperty("versions", out var vs) && vs.ValueKind == JsonValueKind.Array
                ? vs.EnumerateArray().Select(v => v.GetString()).OfType<string>().ToList()
                : [];
            yield return new MalEntry(key, versions, id, summary);
        }
    }

    private async Task<(int Inserted, int Updated)> UpsertAsync(List<MalEntry> found, CancellationToken ct)
    {
        var purls = found.Select(f => f.Purl).Distinct().ToArray();
        var existing = await db.BannedComponents
            .Where(b => b.Source == Source && purls.Contains(b.Purl))
            .ToDictionaryAsync(b => (b.Purl, b.SourceId), ct);
        int ins = 0, upd = 0;
        var now = DateTimeOffset.UtcNow;
        foreach (var f in found)
        {
            var reason = f.Summary ?? "Reported as a malicious package";
            if (existing.TryGetValue((f.Purl, f.Id), out var row))
            {
                // An admin deactivation (Active = false) sticks across syncs.
                if (row.Versions.SequenceEqual(f.Versions) && row.Reason == reason) continue;
                row.Versions = f.Versions;
                row.Reason = reason;
                row.UpdatedAt = now;
                upd++;
            }
            else
            {
                var added = new BannedComponent
                {
                    Purl = f.Purl, Versions = f.Versions, Kind = BannedComponentKind.Malicious,
                    Source = Source, SourceId = f.Id, Reason = reason,
                };
                db.BannedComponents.Add(added);
                existing[(f.Purl, f.Id)] = added;
                ins++;
            }
        }
        await db.SaveChangesAsync(ct);
        return (ins, upd);
    }
}
