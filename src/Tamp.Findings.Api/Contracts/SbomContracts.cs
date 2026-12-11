using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Api.Contracts;

// Normalized SBOM ingest payload. The build orchestrator parses native
// CycloneDX (or any tool's SBOM output) into this shape before POSTing.
// Keeping the wire contract independent of CycloneDX-specific fields
// lets us evolve the canonical shape without breaking ingest clients.
public sealed record SbomIngestRequest(
    // Build context — same address-by-name pattern as IngestRequest.
    string Client,
    string Project,
    string? Component,
    string? ComponentKind,
    string? Flavor,
    string Version,
    string? CommitSha,
    string? Branch,
    string? BuildId,
    string? PullRequestRef,
    // SBOM provenance
    string? SerialNumber,
    string? SpecVersion,
    string? ToolName,
    string? ToolVersion,
    // Graph
    IReadOnlyList<SbomComponentDto> Components,
    IReadOnlyList<SbomDependencyDto> Dependencies,
    // TFND-21: CycloneDX metadata.tools captured verbatim as a list of
    // property bags (vendor, name, version, …). Null means "not provided".
    IReadOnlyList<Dictionary<string, string?>>? MetadataTools = null,
    // TFND-165: who produced this ingest (optional, additive).
    IngestActor? Actor = null,
    // TFND-320: the purls the SBOM's root (CycloneDX metadata.component) depends on directly —
    // its own entry in `dependencies`. Optional and additive: null means "not recorded", and
    // "direct" is then inferred from the edges instead. Purls not among `components` are ignored.
    IReadOnlyList<string>? RootDependencies = null);

public sealed record SbomComponentDto(
    string Purl,
    string Name,
    string Version,
    string? Kind,
    string? License,
    // Optional on the wire: a component with no known vulnerabilities may omit this (treated as empty).
    IReadOnlyList<VulnerabilityDto>? Vulnerabilities = null,
    // TFND-21: algorithm → hash value map (SHA-256, SHA-1, …).
    IReadOnlyDictionary<string, string>? Hashes = null,
    // Producer-asserted: component is outside every shipping project's closure (tamp:devDependency).
    bool DevDependency = false);

public sealed record VulnerabilityDto(
    string AdvisoryId,
    Severity Severity,
    string? Title,
    string? Description,
    string? FixedInVersion,
    string? ReferenceUrl,
    ScannerKind Source,
    // Optional so scanners that report a severity band and nothing else can
    // keep posting the same payload they always have.
    double? CvssScore = null,
    string? CvssVector = null);

public sealed record SbomDependencyDto(
    string ParentPurl,
    string ChildPurl);

public sealed record SbomIngestResponse(
    Guid ComponentVersionId,
    Guid SbomSnapshotId,
    int ComponentsCount,
    int DependenciesCount,
    int VulnerabilitiesCount,
    // TFND-266: the build this landed on (id, version, commit, flavor, branch, PR) — compare its commit with the one sent.
    ResolvedBuild? Build = null);
