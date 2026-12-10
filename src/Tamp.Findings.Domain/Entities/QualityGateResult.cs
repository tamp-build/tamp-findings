namespace Tamp.Findings.Domain.Entities;

/// <summary>
/// An attested code-quality gate verdict for a build (TFND-175): the producer
/// (e.g. SonarQube) attests pass/fail/warn + the failing conditions; findings
/// decides whether it blocks. This is the process half of the quality ship-gate
/// (SA-15) — distinct from the quality SCORE, which counts findings. Recorded as
/// an external control result, kept verbatim for the evidence panel. Replace-on-
/// ingest per build.
/// </summary>
public sealed class QualityGateResult
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ComponentVersionId { get; set; }

    /// <summary>"pass" | "fail" | "warn" — from the tool's alert_status.</summary>
    public string Status { get; set; } = "";

    /// <summary>The failing/measured conditions as JSON: [{metric, op, threshold, actual, status}].</summary>
    public string? ConditionsJson { get; set; }

    /// <summary>Headline measures as JSON (ncloc, code_smells, …) for the panel.</summary>
    public string? MeasuresJson { get; set; }

    public string? AnalysisId { get; set; }

    /// <summary>
    /// Which server attested the verdict: "sonarcloud", "sonarqube:&lt;server>", …
    /// Optional on the wire, and often absent (TFND-311: producers built on
    /// Tamp.Conformance.Quality drop it, TAM-305). Absent is a GAP in the
    /// attestation, not a neutral default — read it through <see cref="StatedSource"/>.
    /// </summary>
    public string? Source { get; set; }

    public DateTimeOffset ObservedAt { get; set; }
    public DateTimeOffset IngestedAt { get; set; } = DateTimeOffset.UtcNow;

    public ComponentVersion? ComponentVersion { get; set; }

    /// <summary>
    /// The source as the producer stated it, or null when it stated none (TFND-311).
    ///
    /// Blank and whitespace-only are the same fact as absent: nobody named the
    /// server. Every reader and the ingest go through this one rule, so a blank
    /// never reaches an API as <c>""</c> and never renders as an empty label that
    /// looks like a source was given. Rows stored blank before TFND-311 are
    /// deliberately NOT backfilled — writing a source in would be an attestation
    /// the producer never made — so readers must normalise too, not just ingest.
    /// A stated source is returned verbatim: it is kept as evidence.
    /// </summary>
    public static string? StatedSource(string? source) =>
        string.IsNullOrWhiteSpace(source) ? null : source;
}
