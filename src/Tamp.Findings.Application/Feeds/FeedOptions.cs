namespace Tamp.Findings.Application.Feeds;

/// <summary>
/// Where the outbound advisory and registry feeds come from, and whether they are used at all
/// (TFND-310, air-gap phase 4 of TFND-306). Bound from the <c>Feeds</c> configuration section, so
/// <c>appsettings.json</c> or environment variables (<c>Feeds__Kev__Url</c>) set it; documented in
/// <c>docs/OPERATIONS.md</c>.
///
/// Every default is the URL the code used before this existed, so an instance that sets nothing
/// behaves exactly as it did.
///
/// Three states per advisory feed, from two settings:
/// <list type="bullet">
///   <item><b>Enabled, with a URL</b> (the default): synced on a timer from that URL — the public
///   source or an internal mirror. An admin may also import a file.</item>
///   <item><b>Enabled, URL empty</b>: no outbound call at all. The feed is fed only by an admin's
///   offline import. This is the fully air-gapped mode.</item>
///   <item><b>Disabled</b>: the instance does not use the feed. No sync, imports are refused, and the
///   gates that match against it read Unknown — never Pass — because nothing was checked.</item>
/// </list>
/// </summary>
public sealed class FeedOptions
{
    public const string Section = "Feeds";

    public KevFeedOptions Kev { get; set; } = new();
    public MaliciousPackageFeedOptions MaliciousPackages { get; set; } = new();
    public RegistryEnrichmentOptions Enrichment { get; set; } = new();
}

/// <summary>The CISA Known Exploited Vulnerabilities catalog (TFND-26) — the kevExposure gate.</summary>
public sealed class KevFeedOptions
{
    public const string DefaultUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    public bool Enabled { get; set; } = true;

    /// <summary>The catalog JSON. Empty = offline import only.</summary>
    public string? Url { get; set; } = DefaultUrl;

    /// <summary>
    /// How old the last successful sync or import may be before the kevExposure gate stops trusting
    /// "no matches". 0 turns the age rule off (only "never synced" and "disabled" then count).
    /// </summary>
    public int MaxAgeDays { get; set; } = FeedDefaults.MaxAgeDays;

    /// <summary>
    /// Largest catalog file the sync will download or an admin may upload. The real one is ~1.5 MB.
    /// </summary>
    public int MaxFileMegabytes { get; set; } = 64;
}

/// <summary>The OSV malicious-package corpus (OpenSSF MAL-* advisories, TFND-211) — the unauthorizedComponent gate.</summary>
public sealed class MaliciousPackageFeedOptions
{
    public const string DefaultBaseUrl = "https://osv-vulnerabilities.storage.googleapis.com";

    public bool Enabled { get; set; } = true;

    /// <summary>
    /// The root of an OSV bucket layout: the sync fetches <c>{BaseUrl}/{ecosystem}/all.zip</c> for
    /// NuGet and npm. A mirror made with <c>gsutil rsync</c> (or any copy of those two files at the
    /// same paths) works. Empty = offline import only.
    /// </summary>
    public string? BaseUrl { get; set; } = DefaultBaseUrl;

    /// <inheritdoc cref="KevFeedOptions.MaxAgeDays"/>
    public int MaxAgeDays { get; set; } = FeedDefaults.MaxAgeDays;

    /// <summary>
    /// Largest archive the sync will download or an admin may upload. npm's all.zip is ~200 MB today.
    /// Either way the file is staged in the temp directory — a 1 GiB emptyDir on the k8s deployment —
    /// and one sync or import runs at a time, so this cap is what keeps that directory from filling.
    /// </summary>
    public int MaxFileMegabytes { get; set; } = 512;

    /// <summary>The <c>{BaseUrl}/{ecosystem}/all.zip</c> the sync fetches, or null in offline mode.</summary>
    public string? ArchiveUrl(string ecosystem) =>
        string.IsNullOrWhiteSpace(BaseUrl) ? null : $"{BaseUrl.TrimEnd('/')}/{ecosystem}/all.zip";
}

/// <summary>
/// The registry lookups that fill an SBOM component's latest version and licence
/// (<c>SbomEnrichmentService</c>). No gate reads what they fill, so turning them off only leaves
/// more components with an unknown licence and no "outdated" signal — it never makes a gate pass.
/// </summary>
public sealed class RegistryEnrichmentOptions
{
    public const string DefaultNuGetSearchUrl = "https://azuresearch-usnc.nuget.org/query";
    public const string DefaultNuGetRegistrationUrl = "https://api.nuget.org/v3/registration5-semver1";
    public const string DefaultNpmRegistryUrl = "https://registry.npmjs.org";

    public bool Enabled { get; set; } = true;

    /// <summary>A NuGet v3 <c>SearchQueryService</c> endpoint. Empty skips NuGet.</summary>
    public string? NuGetSearchUrl { get; set; } = DefaultNuGetSearchUrl;

    /// <summary>A NuGet v3 <c>RegistrationsBaseUrl</c> (uncompressed). Empty skips the licence/date follow-ups.</summary>
    public string? NuGetRegistrationUrl { get; set; } = DefaultNuGetRegistrationUrl;

    /// <summary>An npm registry root. Empty skips npm.</summary>
    public string? NpmRegistryUrl { get; set; } = DefaultNpmRegistryUrl;
}

public static class FeedDefaults
{
    /// <summary>
    /// Both feeds sync daily, so 30 days is roughly a month of consecutive failed syncs — or a
    /// monthly offline import cadence — before a gate stops trusting "no matches". Generous on
    /// purpose: an Unknown can block a build on an enforcing instance.
    /// </summary>
    public const int MaxAgeDays = 30;
}
