using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Domain.Entities;

/// <summary>
/// A source-control server this instance links to (TFND-307, ADR 0020). Instance-level and managed by
/// the instance administrator: "where our code lives" is a fact about the deployment, not a tenant.
///
/// <para><b>Findings never reads from a source host.</b> Code shown on a finding comes from the build's
/// ingest context or coverage report. A host exists for browser links (phase 1) and an optional
/// status written back to a commit (a GitHub check run since TFND-308; a commit status on Forgejo, GitLab,
/// Azure DevOps and Bitbucket Data Center since TFND-309). That is why a private or air-gapped server works:
/// the viewer's browser reaches it, findings does not have to.</para>
///
/// <para><b>The registry is the outbound allowlist.</b> Findings links only to registered, enabled hosts,
/// and a CI run link may use plain http only when its origin is one of them.</para>
///
/// <para>github.com is seeded (<see cref="GitHubComId"/>) and cannot be deleted; every project mapped
/// before TFND-307 points at it.</para>
/// </summary>
public sealed class SourceHost
{
    /// <summary>The seeded github.com host. Fixed, because the TFND-307 migration maps existing projects to it.</summary>
    public static readonly Guid GitHubComId = new("6a1f0c9e-3b7d-4e52-9c1a-2f0e8d4b5a01");

    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>What the admin screen and the project settings call it: "github.com", "Lab Forgejo".</summary>
    public required string Name { get; set; }

    public SourceHostKind Kind { get; set; }

    /// <summary>The browser root, normalised (<see cref="SourceHostUrl.NormalizeBase"/>). Unique.</summary>
    public required string WebBaseUrl { get; set; }

    /// <summary>
    /// Off = no links and no write-back to this host, and its origin stops counting for http CI links —
    /// without losing its configuration or unmapping its projects.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>The seeded github.com row: its name, kind and address are ours, and it cannot be deleted.</summary>
    public bool IsBuiltIn { get; set; }

    /// <summary>Absolute checkout prefixes stripped from scanner paths (<see cref="SourceHosts.RunnerRoots"/>).</summary>
    public List<string> RunnerRoots { get; set; } = [];

    // Generic kind only (LinkTemplate). Null on every other kind.
    public string? FileTemplate { get; set; }
    public string? CommitTemplate { get; set; }
    public string? CompareTemplate { get; set; }

    // ---- Write-back (TFND-308) ------------------------------------------------------------------

    /// <summary>
    /// Where findings writes a status to this host (<see cref="SourceHostApi"/>), with a trailing slash.
    /// Kind-agnostic: github.com's is fixed at <see cref="SourceHostApi.GitHubComApiBase"/>, a GitHub
    /// Enterprise Server's defaults to <c>{WebBaseUrl}/api/v3/</c> and is editable, and the four
    /// commit-status kinds got theirs with their publishers (TFND-309; defaults in SourceHostApi.DefaultFor).
    /// Null = nothing writes to this host (Generic).
    /// </summary>
    public string? ApiBaseUrl { get; set; }

    /// <summary>
    /// Publish a status (on the GitHub kinds, a check run) to commits on this host. Separate from having
    /// credentials: an operator rotating a key, or chasing a noisy check, stops publishing without
    /// destroying the configuration. Moved here from InstanceSettings.GitHubChecksEnabled (TFND-308),
    /// and named for the status rather than for GitHub because phase 3 (TFND-309) switches the other
    /// kinds' status publishers with the same flag.
    /// </summary>
    public bool StatusEnabled { get; set; }

    /// <summary>
    /// What the check or status is called on the commit. Configurable because branch protection rules
    /// are written against the name, and an operator who has already written one should not have to
    /// rewrite it to match ours. Was InstanceSettings.GitHubCheckName.
    /// </summary>
    public string StatusName { get; set; } = DefaultStatusName;

    public const string DefaultStatusName = "tamp.findings";

    /// <summary>
    /// The GitHub App's id on THIS server (github.com or an Enterprise Server: an App belongs to one
    /// server, so its credentials belong to the host, not the instance). Public — it is in the App's
    /// own URL — so not protected. GitHub kinds only.
    /// </summary>
    public string? GitHubAppId { get; set; }

    /// <summary>
    /// The App's RSA private key, PEM, encrypted at rest under the provider-secret key ring
    /// (ProviderSecretProtector.GitHubAppPurpose) and never returned by any API or screen. The
    /// credential that lets this instance ACT AS the App against every installation on this server.
    /// </summary>
    public string? GitHubAppPrivateKeyProtected { get; set; }

    /// <summary>
    /// TFND-309: the access token findings presents when it posts a commit status to a Forgejo/Gitea,
    /// GitLab, Azure DevOps or Bitbucket Data Center host (<see cref="SourceHostApi.PublishesCommitStatus"/>),
    /// encrypted at rest under the provider-secret key ring (ProviderSecretProtector.StatusTokenPurpose) and
    /// never returned by any API or screen — a row only says whether one is stored. The GitHub kinds never
    /// hold one: they keep their App. Scoped by the operator, on the git server, to writing a status
    /// (docs/OPERATIONS.md says which scope each kind needs); findings uses it for nothing else.
    /// </summary>
    public string? StatusCredentialProtected { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    public SourceHostSettings ToSettings() =>
        new(Kind, WebBaseUrl, RunnerRoots, FileTemplate, CommitTemplate, CompareTemplate);
}
