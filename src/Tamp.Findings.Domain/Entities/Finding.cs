using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Entities;

public sealed class Finding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ComponentVersionId { get; set; }

    // Stable line-independent hash used for dedup across builds and across
    // overlapping OpenGrep models — see TFND-6 / F5.
    public required string Hash { get; set; }

    public ScannerKind Scanner { get; set; }
    public required string RuleId { get; set; }
    public Severity Severity { get; set; }

    public required string Title { get; set; }
    public string? Description { get; set; }
    public string? FilePath { get; set; }
    public int? Line { get; set; }
    public string? Snippet { get; set; }

    // TFND-276: the flagged lines with a few lines either side, for display.
    // Separate from Snippet because Snippet is part of the identity hash and
    // context must not be — an edit two lines away is not a different finding.
    // Separate from Source because Source is opaque producer provenance (JSON
    // for SonarQube and Tamp's Roslyn emitter), and a reader cannot tell code
    // from provenance by looking. Null when the producer sent none; display then
    // falls back to the build's stored coverage source.
    public string? CodeContext { get; set; }
    public int? CodeContextFirstLine { get; set; }

    // TFND-17: Trivy emits secrets / misconfigurations / vulnerabilities all
    // under one scanner name. SARIF rule tags distinguish them; the value
    // here is null for scanners that don't sub-categorise.
    public string? SubCategory { get; set; }

    // TFND-175: opaque native-tool provenance for quality/SAST sources (SonarQube MQR
    // impacts, severityRaw, effort, analysisId), stored verbatim for the drill-down.
    public string? Source { get; set; }

    // TFND-16: the package this finding is ABOUT, for scanners that report
    // against a dependency rather than against source.
    //
    // OsvScanner and Trivy's vulnerability detector both find CVEs in
    // dependencies, and both arrive as Finding rows — while Grype's arrive as
    // Vulnerability rows through the SBOM path. Two parallel CVE paths, and
    // only one of them fed the SBOM picture: the same CVE on the same package
    // counted once or twice depending on which scanner happened to see it.
    //
    // The purl is what lets the reconciler attach one to the other, giving each
    // (component, advisory) pair ONE source of truth. Null for everything that
    // is not a dependency finding — and, importantly, also null when a scanner
    // reports a CVE but does not say which package, which is a state the
    // reconciler reports rather than guesses at.
    public string? Purl { get; set; }

    public FindingStatus Status { get; set; } = FindingStatus.Open;

    public DateTimeOffset FirstSeen { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeen { get; set; } = DateTimeOffset.UtcNow;

    public ComponentVersion? ComponentVersion { get; set; }
}
