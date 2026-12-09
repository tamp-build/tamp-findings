namespace Tamp.Findings.Api.Contracts;

// TFND-289: POST /ingest/build-run response. The accounting (lines read, lines ignored, runs and whether each
// replaced an earlier upload) is the point: a producer must be able to tell "stored what I sent" from "stored
// part of it" without reading the database (TFND-295's principle).
public sealed record BuildRunIngestResponse(
    Guid ComponentVersionId,
    int LinesRead,
    int LinesIgnored,
    IReadOnlyList<BuildRunRecorded> Runs,
    ResolvedBuild Build);

/// <param name="Status">succeeded | failed | cancelled | incomplete (no build.finished in the stream).</param>
/// <param name="Replaced">True when this runId was already stored on the build and this upload replaced it.</param>
/// <param name="CiRunUrl">The CI run this run was linked to (TFND-297), as stored; null when none was sent.</param>
public sealed record BuildRunRecorded(
    string RunId,
    string BuildId,
    string Status,
    int Targets,
    double? DurationMs,
    bool Replaced,
    string? CiRunUrl = null);
