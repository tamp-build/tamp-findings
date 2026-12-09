using Tamp.Findings.Domain.Values;
using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Api.Contracts;

// Body of POST /ingest/scan-runs. Build orchestrator posts one of these
// per (scanner, ComponentVersion) at the end of every scan target.
public sealed record ScanRunIngestRequest(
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
    IReadOnlyList<ScanRunReceiptDto> Receipts,
    // TFND-165: who produced this ingest (optional, additive).
    IngestActor? Actor = null);

public sealed record ScanRunReceiptDto(
    ScannerKind Scanner,
    ScanRunStatus Status,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    int FindingsCount,
    string? ToolName,
    string? ToolVersion,
    string? Notes,
    // Quality-gate verdict (TFND-175): a SonarQube-style pass/fail attested on the scan-ran
    // receipt. "PASS"/"FAIL"/null; GateDetails carries the failing conditions. Feeds the
    // qualityGate gate (SA-15). Optional + additive — other scanners leave it null.
    string? GateStatus = null,
    string? GateDetails = null,
    // TFND-272: the run itself, kept as its own record (every rescan, not only the latest). All optional
    // and additive. RawOutputBase64 is the scanner's own output file, byte-exact so its sha256 matches
    // the file on the build agent; RawFormat names it ("osv-json" is parsed server-side for packages
    // and reported advisories, anything else is stored as-is). Over 8 MiB it is not stored.
    int? ExitCode = null,
    string? CommandLine = null,
    string? AdvisorySource = null,
    string? RawOutputBase64 = null,
    string? RawFormat = null,
    string? RawFileName = null);

public sealed record ScanRunIngestResponse(
    Guid ComponentVersionId,
    int ReceiptsUpserted,
    // TFND-266: the build this landed on (id, version, commit, flavor, branch, PR) — compare its commit with the one sent.
    ResolvedBuild? Build = null,
    // TFND-272: one entry per receipt — the run it was recorded as, and what became of its raw output.
    IReadOnlyList<ScanRunRecorded>? Runs = null);

/// <param name="RawOutput">"stored" | "shared" (byte-identical to an earlier run's) | "none" | "too-large" | "invalid-base64".</param>
/// <param name="RawParseError">Set when raw output was stored but did not parse as its declared format.</param>
public sealed record ScanRunRecorded(
    ScannerKind Scanner, Guid RunId, string RawOutput, string? RawSha256 = null, int? PackagesScanned = null, string? RawParseError = null);

// Per-scanner state surfaced on /aggregates so the SPA can render
// "scanned · clean" vs "never scanned" without re-querying.
public sealed record ScanRunSummaryDto(
    ScannerKind Scanner,
    ScanRunStatus Status,
    DateTimeOffset CompletedAt,
    int FindingsCount,
    string? ToolName,
    string? ToolVersion);
