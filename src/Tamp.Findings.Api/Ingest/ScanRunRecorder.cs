using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Api.Contracts;
using Tamp.Findings.Api.Ingest.Raw;
using Tamp.Findings.Application.Retention;
using Tamp.Findings.Application.ScanRuns;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Api.Ingest;

// Records each posted receipt as its own ScanRun (TFND-272), with the scanner's raw output as its
// evidence of record. The receipt upsert stays as it was — the "latest" view the gates read — and is
// pointed at the run it now mirrors.
public static class ScanRunRecorder
{
    private const int MaxFormat = 32;
    private const int MaxEcosystems = 512;

    public static async Task<(ScanRun Run, ScanRunRecorded Outcome)> RecordAsync(
        FindingsDbContext db, Guid componentVersionId, ScanRunReceiptDto r, CancellationToken ct)
    {
        // Postgres keeps microseconds; a DateTimeOffset carries 100ns ticks. Truncate once so the retry
        // match below compares what was stored with what was sent, not a rounding artefact.
        var started = Micro(r.StartedAt);
        var completed = Micro(r.CompletedAt);

        // A re-posted ingest of the same artifacts (a retried CI step) is the same run — same build,
        // scanner, start and end — and updates it rather than counting a rescan that never happened.
        var run = db.ScanRuns.Local.FirstOrDefault(x => x.ComponentVersionId == componentVersionId
                && x.Scanner == r.Scanner && x.StartedAt == started && x.CompletedAt == completed)
            ?? await db.ScanRuns.FirstOrDefaultAsync(x => x.ComponentVersionId == componentVersionId
                && x.Scanner == r.Scanner && x.StartedAt == started && x.CompletedAt == completed, ct);
        if (run is null)
        {
            run = new ScanRun { ComponentVersionId = componentVersionId, Scanner = r.Scanner, StartedAt = started, CompletedAt = completed };
            db.ScanRuns.Add(run);
        }
        run.Status = r.Status;
        run.FindingsCount = r.FindingsCount;
        run.ToolName = r.ToolName;
        run.ToolVersion = r.ToolVersion;
        run.Notes = r.Notes;
        run.GateStatus = r.GateStatus;
        run.GateDetails = r.GateDetails;
        run.ExitCode = r.ExitCode ?? run.ExitCode;
        run.CommandLine = Clamp(r.CommandLine, 1024) ?? run.CommandLine;
        run.AdvisorySource = Clamp(r.AdvisorySource, 256) ?? run.AdvisorySource;
        run.IngestedAt = DateTimeOffset.UtcNow;

        if (string.IsNullOrEmpty(r.RawOutputBase64))
            return (run, new ScanRunRecorded(r.Scanner, run.Id, "none"));

        // Size first, from the encoded length, so an oversized body is never decoded into memory.
        if ((long)r.RawOutputBase64.Length / 4 * 3 > ScanRunRetention.MaxRawOutputBytes + 3)
            return (run, new ScanRunRecorded(r.Scanner, run.Id, "too-large"));
        byte[] raw;
        try { raw = Convert.FromBase64String(r.RawOutputBase64); }
        catch (FormatException) { return (run, new ScanRunRecorded(r.Scanner, run.Id, "invalid-base64")); }
        if (raw.Length > ScanRunRetention.MaxRawOutputBytes)
            return (run, new ScanRunRecorded(r.Scanner, run.Id, "too-large"));

        var format = Clamp(string.IsNullOrWhiteSpace(r.RawFormat) ? "raw" : r.RawFormat.Trim().ToLowerInvariant(), MaxFormat)!;
        var artifact = await RawArtifactStore.UpsertAsync(db, componentVersionId, RawArtifactKind.ScanOutput, format,
            Clamp(r.RawFileName, 512), r.ToolName, raw, ct, contentAddressed: true);
        var shared = db.Entry(artifact).State != EntityState.Added;
        run.RawReportArtifact = artifact;
        run.RawOutputPruned = false;

        // Stored either way: the bytes are the evidence even when we cannot read them. Unparseable output
        // just lifts nothing, and the response says why.
        string? parseError = null;
        if (format == OsvScannerJson.Format)
        {
            try
            {
                var report = OsvScannerJson.Parse(raw);
                run.PackagesScanned = report.Packages.Count;
                run.Ecosystems = Clamp(report.EcosystemSummary, MaxEcosystems);
                run.ReportedAdvisories = report.AdvisoryKeys();
            }
            catch (OsvScannerJson.MalformedException ex) { parseError = ex.Message; }
        }

        return (run, new ScanRunRecorded(r.Scanner, run.Id, shared ? "shared" : "stored", artifact.Sha256, run.PackagesScanned, parseError));
    }

    private static DateTimeOffset Micro(DateTimeOffset d) => d.AddTicks(-(d.Ticks % 10));

    private static string? Clamp(string? s, int max) =>
        string.IsNullOrWhiteSpace(s) ? null : s.Length <= max ? s : s[..(max - 1)] + "…";
}
