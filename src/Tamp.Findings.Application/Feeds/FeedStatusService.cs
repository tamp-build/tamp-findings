using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.Feeds;

/// <summary>Stable names for the feeds, used in audit subjects and on screen.</summary>
public static class FeedKeys
{
    public const string Kev = "kev";
    /// <summary>Also the <c>BannedComponent.Source</c> of every row the feed writes.</summary>
    public const string MaliciousPackages = "osv-malicious";
    public const string Enrichment = "enrichment";

    /// <summary>The ecosystems the malicious-package feed covers, as OSV spells them.</summary>
    public static readonly IReadOnlyList<string> MaliciousEcosystems = ["NuGet", "npm"];
}

/// <summary>
/// How a feed's successful updates are recorded (TFND-310).
///
/// The KEV feed needs no record of its own: every successful sync stamps
/// <c>KevAdvisory.LastSyncedAt</c> on every row in the catalog, so the newest stamp IS the last
/// success. The malicious-package feed has no such column — an unchanged archive (304, or rows that
/// did not change) touches nothing — so its successes are recorded in the audit trail, one entry per
/// ecosystem: <c>feed.synced</c> by the system, <c>feed.imported</c> by the admin who uploaded the
/// file. That costs no migration, and "where did the data the gates trust come from, and when" is an
/// assessor's question anyway (RA-5(2): update the vulnerabilities scanned for). KEV writes the same
/// entries for the same reason, though its status is read from the rows.
/// </summary>
public static class FeedAudit
{
    public const string Synced = "feed.synced";
    public const string Imported = "feed.imported";

    /// <summary><c>feed:kev</c>, <c>feed:osv-malicious:npm</c>. Fits AuditEntry.SubjectKind (60).</summary>
    public static string Subject(string feed, string? part = null) =>
        part is null ? $"feed:{feed}" : $"feed:{feed}:{part}";
}

/// <summary>One URL a feed fetches from, labelled for the admin panel. Url null = not configured.</summary>
public sealed record FeedSource(string Label, string? Url);

/// <summary>One ecosystem of a multi-part feed and when it last updated successfully.</summary>
public sealed record FeedPartStatus(string Name, DateTimeOffset? LastSuccessAt);

/// <summary>Everything the admin panel shows about one feed (TFND-310).</summary>
public sealed record FeedStatus(
    string Key,
    string Title,
    bool Enabled,
    // True when there is a URL to sync from; false = offline import only.
    bool AutoSync,
    IReadOnlyList<FeedSource> Sources,
    DateTimeOffset? LastSuccessAt,
    int MaxAgeDays,
    // Null for a feed no gate reads (registry enrichment).
    FeedReading? Reading,
    IReadOnlyList<FeedPartStatus> Parts,
    string? Detail);

/// <summary>The two readings the gates need, as of <see cref="At"/>.</summary>
public sealed record FeedReadings(FeedReading Kev, FeedReading MaliciousPackages, DateTimeOffset At);

/// <summary>
/// Process-wide memo of <see cref="FeedReadings"/>. The malicious-package half reads the audit trail,
/// which has no index on action, and a status sweep builds risk inputs once per project — so the
/// answer is kept for a minute and dropped the moment this process syncs or imports a feed.
/// </summary>
public sealed class FeedReadingsCache
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(1);
    private readonly object _gate = new();
    private FeedReadings? _value;

    public FeedReadings? Get(DateTimeOffset now)
    {
        lock (_gate) return _value is { } v && now - v.At < Lifetime ? v : null;
    }

    public void Set(FeedReadings value) { lock (_gate) _value = value; }

    public void Invalidate() { lock (_gate) _value = null; }
}

/// <summary>
/// Whether each feed is current, for the gates and for the admin panel (TFND-310).
///
/// The rule, in order: a feed turned off in configuration is not current; a feed with no successful
/// sync or import ever is not current; a feed whose last success is older than its MaxAgeDays (when
/// that is above 0) is not current. Anything else is. "Not current" never fails a gate by itself —
/// it turns a would-be Pass into Unknown (see GateEvaluator.WithFeed).
/// </summary>
public sealed class FeedStatusService(FindingsDbContext db, FeedOptions options, FeedReadingsCache cache, TimeProvider? clock = null)
{
    public const string KevTitle = "KEV feed";
    public const string MaliciousTitle = "malicious-package feed";

    private DateTimeOffset Now => (clock ?? TimeProvider.System).GetUtcNow();

    /// <summary>The readings the kevExposure and unauthorizedComponent gates use.</summary>
    public async Task<FeedReadings> ReadingsAsync(CancellationToken ct = default)
    {
        var now = Now;
        if (cache.Get(now) is { } cached) return cached;

        var kev = Evaluate(KevTitle, options.Kev.Enabled, await KevLastSuccessAsync(ct), options.Kev.MaxAgeDays, now);
        var parts = await MaliciousPartsAsync(ct);
        var mal = EvaluateParts(MaliciousTitle, options.MaliciousPackages.Enabled, parts, options.MaliciousPackages.MaxAgeDays, now);

        var readings = new FeedReadings(kev, mal, now);
        cache.Set(readings);
        return readings;
    }

    /// <summary>All three feeds, for the admin panel. Not cached: it is read by a person, rarely.</summary>
    public async Task<IReadOnlyList<FeedStatus>> StatusAsync(CancellationToken ct = default) =>
        [await KevStatusAsync(ct), await MaliciousStatusAsync(ct), await EnrichmentStatusAsync(ct)];

    public async Task<FeedStatus> KevStatusAsync(CancellationToken ct = default)
    {
        var k = options.Kev;
        var last = await KevLastSuccessAsync(ct);
        var count = await db.KevAdvisories.CountAsync(ct);
        var newest = count == 0 ? null : await db.KevAdvisories.MaxAsync(x => (DateOnly?)x.DateAdded, ct);
        return new FeedStatus(
            FeedKeys.Kev, "CISA KEV catalog", k.Enabled, !string.IsNullOrWhiteSpace(k.Url),
            [new FeedSource("Catalog JSON", Blank(k.Url))],
            last, k.MaxAgeDays,
            Evaluate(KevTitle, k.Enabled, last, k.MaxAgeDays, Now),
            [],
            // The newest entry's date says how current the CONTENT is, which an import of an old file
            // would otherwise hide behind a fresh "last updated".
            count == 0 ? "No catalog entries yet." : $"{count:N0} CVEs; newest added to the catalog {newest:yyyy-MM-dd}.");
    }

    public async Task<FeedStatus> MaliciousStatusAsync(CancellationToken ct = default)
    {
        var m = options.MaliciousPackages;
        var parts = await MaliciousPartsAsync(ct);
        var count = await db.BannedComponents.CountAsync(b => b.Active && b.Source == FeedKeys.MaliciousPackages, ct);
        return new FeedStatus(
            FeedKeys.MaliciousPackages, "OSV malicious packages", m.Enabled, !string.IsNullOrWhiteSpace(m.BaseUrl),
            FeedKeys.MaliciousEcosystems.Select(e => new FeedSource($"{e} archive", m.ArchiveUrl(e))).ToList(),
            Oldest(parts), m.MaxAgeDays,
            EvaluateParts(MaliciousTitle, m.Enabled, parts, m.MaxAgeDays, Now),
            parts,
            $"{count:N0} active entries on the unauthorized-component list.");
    }

    public async Task<FeedStatus> EnrichmentStatusAsync(CancellationToken ct = default)
    {
        var r = options.Enrichment;
        var last = await db.SbomComponents.MaxAsync(c => c.EnrichedAt, ct);
        return new FeedStatus(
            FeedKeys.Enrichment, "Package registry enrichment", r.Enabled,
            r.Enabled && (Blank(r.NuGetSearchUrl) ?? Blank(r.NpmRegistryUrl)) is not null,
            [
                new FeedSource("NuGet search", Blank(r.NuGetSearchUrl)),
                new FeedSource("NuGet registration", Blank(r.NuGetRegistrationUrl)),
                new FeedSource("npm registry", Blank(r.NpmRegistryUrl)),
            ],
            last, 0, null, [],
            "Fills latest versions and licences on SBOM components when a build asks. No gate reads it.");
    }

    /// <summary>The pure rule, for one feed or one part of one.</summary>
    public static FeedReading Evaluate(string title, bool enabled, DateTimeOffset? lastSuccess, int maxAgeDays, DateTimeOffset now, string? part = null)
    {
        var what = part is null ? title : $"{title} for {part}";
        if (!enabled) return new FeedReading(false, $"the {title} is turned off on this instance");
        if (lastSuccess is not { } last) return new FeedReading(false, $"the {what} has never synced or been imported");
        var days = (int)Math.Floor((now - last).TotalDays);
        if (maxAgeDays > 0 && now - last > TimeSpan.FromDays(maxAgeDays))
            return new FeedReading(false, $"the {what} was last updated {days} days ago, past the {maxAgeDays}-day limit");
        return FeedReading.Ok;
    }

    /// <summary>A multi-part feed is only as current as its least current part.</summary>
    public static FeedReading EvaluateParts(string title, bool enabled, IReadOnlyList<FeedPartStatus> parts, int maxAgeDays, DateTimeOffset now)
    {
        if (!enabled) return Evaluate(title, enabled, null, maxAgeDays, now);
        foreach (var p in parts.OrderBy(p => p.LastSuccessAt ?? DateTimeOffset.MinValue))
        {
            var r = Evaluate(title, true, p.LastSuccessAt, maxAgeDays, now, p.Name);
            if (!r.Current) return r;
        }
        return FeedReading.Ok;
    }

    private async Task<DateTimeOffset?> KevLastSuccessAsync(CancellationToken ct) =>
        await db.KevAdvisories.MaxAsync(x => (DateTimeOffset?)x.LastSyncedAt, ct);

    private async Task<IReadOnlyList<FeedPartStatus>> MaliciousPartsAsync(CancellationToken ct)
    {
        var subjects = FeedKeys.MaliciousEcosystems.Select(e => FeedAudit.Subject(FeedKeys.MaliciousPackages, e)).ToArray();
        var recorded = await db.AuditEntries.AsNoTracking()
            .Where(a => (a.Action == FeedAudit.Synced || a.Action == FeedAudit.Imported)
                && a.SubjectKind != null && subjects.Contains(a.SubjectKind))
            .GroupBy(a => a.SubjectKind!)
            .Select(g => new { Subject = g.Key, At = g.Max(a => a.At) })
            .ToDictionaryAsync(x => x.Subject, x => (DateTimeOffset?)x.At, ct);

        // An instance that synced before TFND-310 has rows but no feed.synced entries until its first
        // sync under this code, a minute or so after startup. Until then the newest feed row is the
        // best evidence of a past success there is — and without it every such instance would flip its
        // unauthorizedComponent gates to Unknown for the length of an npm download after each deploy.
        DateTimeOffset? legacy = null;
        if (recorded.Count == 0)
            legacy = await db.BannedComponents.Where(b => b.Source == FeedKeys.MaliciousPackages)
                .MaxAsync(b => (DateTimeOffset?)b.UpdatedAt, ct);

        return FeedKeys.MaliciousEcosystems
            .Select(e => new FeedPartStatus(e, recorded.GetValueOrDefault(FeedAudit.Subject(FeedKeys.MaliciousPackages, e)) ?? legacy))
            .ToList();
    }

    private static DateTimeOffset? Oldest(IReadOnlyList<FeedPartStatus> parts) =>
        parts.Count == 0 || parts.Any(p => p.LastSuccessAt is null) ? null : parts.Min(p => p.LastSuccessAt);

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
