using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Entities;

// One execution of a scanner against a build (TFND-272). The ScanRunReceipt is one mutable row per
// (build, scanner) and every re-ingest replaced it — so the daily rescan of an unchanged commit, which
// exists to catch a CVE published AFTER the code shipped, left only its last run behind (cd37b54 was
// scanned six times Dec 3–8; one receipt survived). A run is its own record: append-only, kept for the
// life of the build, and the receipt stays as the "latest" pointer the gates and dashboards read.
//
// The run-detail fields are what a clean result invites an auditor to ask: when it ran (real start/end,
// not the artifact mtime), against what advisory data, how many packages it checked, what it reported
// and the tool's exit code. All optional — a scanner whose producer doesn't report them leaves null,
// which the receipt view shows as "not recorded" rather than inventing a value.
public sealed class ScanRun
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ComponentVersionId { get; set; }
    public ScannerKind Scanner { get; set; }

    public ScanRunStatus Status { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset CompletedAt { get; set; }
    public int FindingsCount { get; set; }

    public string? ToolName { get; set; }
    public string? ToolVersion { get; set; }
    public string? Notes { get; set; }
    public string? GateStatus { get; set; }
    public string? GateDetails { get; set; }

    public int? ExitCode { get; set; }
    public string? CommandLine { get; set; }      // the scanner invocation, as run
    public string? AdvisorySource { get; set; }   // e.g. "osv.dev API (live query)"; the query time is CompletedAt

    // Lifted from the raw output at ingest (osv-scanner JSON), so the history can summarise runs
    // without re-reading every raw file. Null = the run carried no parseable raw output (unknown),
    // which is different from 0 / empty (checked, found nothing).
    public int? PackagesScanned { get; set; }
    public string? Ecosystems { get; set; }       // "NuGet 160 · npm 3"
    // "<advisory id> <package>@<version>" for each vulnerability the run reported. First-seen /
    // last-seen per advisory on a commit falls out of these across its runs.
    public List<string>? ReportedAdvisories { get; set; }

    // The raw scanner output this run produced, stored as a RawReportArtifact (content-addressed, so a
    // rescan with byte-identical output shares one artifact). Null with RawOutputPruned=false: the
    // producer never sent it (every scan before TFND-272). Null with RawOutputPruned=true: it was kept
    // and later dropped by the retention cap (ScanRunRetention).
    public Guid? RawReportArtifactId { get; set; }
    public bool RawOutputPruned { get; set; }

    public DateTimeOffset IngestedAt { get; set; } = DateTimeOffset.UtcNow;

    public ComponentVersion? ComponentVersion { get; set; }
    public RawReportArtifact? RawReportArtifact { get; set; }
}
