using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Build.Adapters;

// Wire-shape DTOs that exactly mirror the API's IngestRequest /
// SbomIngestRequest. Duplicated rather than sharing the API project's
// types because the build orchestrator deliberately has no reference to
// the API runtime; only the wire contract matters. If the contract ever
// drifts, integration tests will catch it.
// TFND: who produced this ingest (tamp workerId → actor {id,kind}, wire contract
// tamp-ingest-v1 v1.3; persisted by the API per TFND-165). Kind is "Agent" | "Human"
// (PascalCase — matches the API's IngestActorKind JsonStringEnumConverter).
public sealed record IngestActorDto(string Id, string Kind);

public sealed record IngestRequestDto(
    string Client,
    string Project,
    string Component,
    string? ComponentKind,
    string? Flavor,
    string Version,
    string? CommitSha,
    string? Branch,
    string? BuildId,
    string? PullRequestRef,
    ScannerKind Scanner,
    IReadOnlyList<IngestFindingDto> Findings,
    IngestActorDto? Actor = null);

public sealed record IngestFindingDto(
    string RuleId,
    Severity Severity,
    string Title,
    string? Description,
    string? FilePath,
    int? Line,
    string? Snippet,
    string? SubCategory = null,
    // TFND-276: the flagged lines with context either side, for display only.
    string? CodeContext = null,
    int? CodeContextFirstLine = null,
    // Native-tool provenance, stored verbatim on the finding (API IngestFinding.Source).
    string? Source = null);

public sealed record SbomIngestRequestDto(
    string Client,
    string Project,
    string Component,
    string? ComponentKind,
    string? Flavor,
    string Version,
    string? CommitSha,
    string? Branch,
    string? BuildId,
    string? PullRequestRef,
    string? SerialNumber,
    string? SpecVersion,
    string? ToolName,
    string? ToolVersion,
    IReadOnlyList<SbomComponentDto> Components,
    IReadOnlyList<SbomDependencyDto> Dependencies,
    // TFND-21: full CycloneDX metadata.tools shape, list of property bags.
    IReadOnlyList<Dictionary<string, string?>>? MetadataTools = null,
    IngestActorDto? Actor = null);

public sealed record SbomComponentDto(
    string Purl,
    string Name,
    string Version,
    string? Kind,
    string? License,
    IReadOnlyList<VulnerabilityDto> Vulnerabilities,
    // TFND-21: algorithm → hash value map (SHA-256, SHA-1, etc.).
    IReadOnlyDictionary<string, string>? Hashes = null,
    // TFND-275: outside every shipping project's closure (test/build-only). Findings shows such
    // packages in a separate, visible section; it does not let the flag excuse a denied licence.
    bool DevDependency = false);

public sealed record VulnerabilityDto(
    string AdvisoryId,
    Severity Severity,
    string? Title,
    string? Description,
    string? FixedInVersion,
    string? ReferenceUrl,
    ScannerKind Source);

public sealed record SbomDependencyDto(
    string ParentPurl,
    string ChildPurl);
