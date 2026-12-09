using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Retention;

/// <summary>
/// Bounds what keeping every scan run costs (TFND-272).
///
/// The run ROWS are small and kept for the life of their build; the operator's build-retention window
/// (<see cref="RetentionService"/>) removes them with the build, by cascade, like every other piece of
/// a build's evidence. What can grow is the RAW OUTPUT: the daily rescan of a long-lived commit adds a
/// run every day, and raw test reports alone already hold 237 MB across 8,487 files on the lab.
///
/// Two caps, both applied at ingest so the store is bounded at all times rather than until a sweep:
///  * size — one raw output over <see cref="MaxRawOutputBytes"/> is not stored (the run says so);
///  * count — raw output is kept on the newest <see cref="RawOutputRunsKept"/> runs per (build, scanner).
///    Older runs keep everything lifted from it (packages, ecosystems, reported advisories), so the
///    history and first-seen dates survive; only the downloadable file goes, and the run is marked
///    pruned so the receipt view can say why it is missing.
///
/// Content addressing does most of the work before either cap: a rescan whose output is byte-identical
/// to an earlier run's (clean, same packages) shares that run's artifact and stores nothing new.
/// </summary>
public static class ScanRunRetention
{
    public const int RawOutputRunsKept = 30;
    public const int MaxRawOutputBytes = 8 * 1024 * 1024;

    /// <summary>Applies the count cap to one build's runs of one scanner; returns how many runs lost their raw output.</summary>
    public static async Task<int> PruneRawOutputAsync(
        FindingsDbContext db, Guid componentVersionId, ScannerKind scanner, CancellationToken ct = default)
    {
        var stale = await db.ScanRuns
            .Where(r => r.ComponentVersionId == componentVersionId && r.Scanner == scanner && r.RawReportArtifactId != null)
            .OrderByDescending(r => r.CompletedAt).ThenByDescending(r => r.IngestedAt)
            .Skip(RawOutputRunsKept)
            .ToListAsync(ct);
        foreach (var r in stale)
        {
            r.RawReportArtifactId = null;
            r.RawOutputPruned = true;
        }
        if (stale.Count > 0) await db.SaveChangesAsync(ct);

        // Scan output nothing points at any more. Scoped to this build's scan-output kind: test and
        // coverage reports are not run-referenced and must never match.
        await db.RawReportArtifacts
            .Where(a => a.ComponentVersionId == componentVersionId && a.Kind == RawArtifactKind.ScanOutput
                && !db.ScanRuns.Any(r => r.RawReportArtifactId == a.Id))
            .ExecuteDeleteAsync(ct);
        return stale.Count;
    }
}
