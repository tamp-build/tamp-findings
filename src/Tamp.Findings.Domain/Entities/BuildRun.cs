namespace Tamp.Findings.Domain.Entities;

// One tamp invocation against a build (TFND-288/290): what tamp-beacon used to record, now evidence on the
// build. Built from Tamp's NDJSON event stream (ADR 0019 `#0b`), parsed server-side at POST /ingest/build-run.
//
// Append-only per run: a build (commit) is run many times — a CI job calls tamp more than once, a re-run of
// the job, the nightly rescan — and the duration history is the point, so a new tamp runId adds a row and
// only a re-post of the SAME runId replaces one (idempotent upload). "Latest run" is a query, never a pointer
// that gets overwritten (the TFND-272 lesson).
//
// Deliberately NOT kept: the event stream's workerId (it carries a login/email), target outputTail (failure
// output, not confirmed redacted upstream) and the raw stream itself. Status, timing and reasons are enough
// for the history; a failing target's detail lives in the CI log.
public sealed class BuildRun
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ComponentVersionId { get; set; }

    public string RunId { get; set; } = "";        // tamp runId: one per process invocation
    public string TampBuildId { get; set; } = "";  // tamp buildId: one per build-graph run (the OTLP trace id)
    public string SchemaVersion { get; set; } = "";

    // succeeded | failed | cancelled — as tamp's build.finished reports it — or incomplete when the stream
    // has no build.finished (the process died, or the upload was cut short). Never assumed to be success.
    public string Status { get; set; } = "";

    public DateTimeOffset? StartedAt { get; set; }
    public DateTimeOffset? FinishedAt { get; set; }
    public double? DurationMs { get; set; }
    public int? ExitCode { get; set; }
    public string? FirstFailedTarget { get; set; }
    public string? Reason { get; set; }
    public List<string> RequestedTargets { get; set; } = [];

    // TFND-297: the CI run that produced this tamp invocation (e.g. a GitHub Actions run page), as the
    // poster supplied it on ?ciRunUrl=. Validated at ingest: absolute https, at most MaxCiRunUrlLength
    // characters, no whitespace. Null when the poster did not send one.
    public string? CiRunUrl { get; set; }

    public const int MaxCiRunUrlLength = 512;

    public int TargetsTotal { get; set; }
    public int Succeeded { get; set; }
    public int Failed { get; set; }
    public int Skipped { get; set; }
    public int NotRun { get; set; }
    public int Cancelled { get; set; }

    public DateTimeOffset IngestedAt { get; set; } = DateTimeOffset.UtcNow;

    public ComponentVersion? ComponentVersion { get; set; }
    public ICollection<BuildRunTarget> Targets { get; set; } = [];
}

// One target's outcome inside a BuildRun, in the order tamp first reported it.
public sealed class BuildRunTarget
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid BuildRunId { get; set; }
    public int Order { get; set; }
    public string Name { get; set; } = "";

    // success | failure | skipped | not_run | cancelled (tamp's vocabulary), or incomplete when the target
    // started and the stream never said how it ended.
    public string Status { get; set; } = "";
    public DateTimeOffset? StartedAt { get; set; }
    public double? DurationMs { get; set; }
    public string? Reason { get; set; }

    public BuildRun? BuildRun { get; set; }
}
