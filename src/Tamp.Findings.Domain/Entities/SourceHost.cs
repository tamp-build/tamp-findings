using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Domain.Entities;

/// <summary>
/// A source-control server this instance links to (TFND-307, ADR 0020). Instance-level and managed by
/// the instance administrator: "where our code lives" is a fact about the deployment, not a tenant.
///
/// <para><b>Findings never reads from a source host.</b> Code shown on a finding comes from the build's
/// ingest context or coverage report. A host exists for browser links (phase 1) and, later, an optional
/// status written back to a commit (TFND-308/309). That is why a private or air-gapped server works:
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

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    public SourceHostSettings ToSettings() =>
        new(Kind, WebBaseUrl, RunnerRoots, FileTemplate, CommitTemplate, CompareTemplate);
}
