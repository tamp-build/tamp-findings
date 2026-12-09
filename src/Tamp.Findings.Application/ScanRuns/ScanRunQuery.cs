using System.Globalization;
using System.IO.Compression;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.ScanRuns;

/// <summary>
/// Read side of scan-run history (TFND-272): every run of a scanner across a commit's builds, and the
/// receipt of one run — what it checked, against what, what it said, and the raw file it said it in.
/// </summary>
public sealed class ScanRunQuery(FindingsDbContext db)
{
    /// <summary>The scanners behind the CVE result.</summary>
    public static readonly ScannerKind[] Sca = [ScannerKind.OsvScanner, ScannerKind.Grype];

    /// <summary>
    /// Runs of <paramref name="scanners"/> for each commit in <paramref name="commitShas"/>, across all of
    /// the commit's canonical builds (any flavor). Commits with no run are absent.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, CommitScanRuns>> CommitRunsAsync(
        Guid projectId, IReadOnlyCollection<string> commitShas, IReadOnlyCollection<ScannerKind> scanners, CancellationToken ct = default)
    {
        if (commitShas.Count == 0) return new Dictionary<string, CommitScanRuns>();
        var shas = commitShas.ToArray();
        var kinds = scanners.ToArray();

        // Canonical only, matching CommitHistory: the rows these hang under are canonical commits.
        var cvs = await db.ComponentVersions.AsNoTracking()
            .Where(cv => cv.ProjectId == projectId && cv.CommitSha != null && shas.Contains(cv.CommitSha)
                && cv.PullRequestRef == null && (cv.BranchName == null || cv.BranchName == "main" || cv.BranchName == "master"))
            .Select(cv => new { cv.Id, cv.CommitSha, cv.Flavor })
            .ToListAsync(ct);
        if (cvs.Count == 0) return new Dictionary<string, CommitScanRuns>();
        var cvIds = cvs.Select(c => c.Id).ToArray();
        var flavor = cvs.ToDictionary(c => c.Id, c => c.Flavor);

        var runs = await db.ScanRuns.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId) && kinds.Contains(r.Scanner))
            .Select(r => new RunRow(r.Id, r.ComponentVersionId, null, r.Scanner, r.Status, r.StartedAt, r.CompletedAt,
                r.FindingsCount, r.ToolName, r.ToolVersion, r.Notes, r.ExitCode, r.CommandLine, r.AdvisorySource,
                r.PackagesScanned, r.Ecosystems, r.ReportedAdvisories, r.RawReportArtifactId != null, r.RawOutputPruned, false))
            .ToListAsync(ct);

        // A receipt no run backs (written before TFND-272's backfill, or seeded directly) still happened:
        // show it as a run of its own rather than lose the scan from the history.
        var backed = runs.Select(r => (r.ComponentVersionId, r.Scanner)).ToHashSet();
        var legacy = (await db.ScanRunReceipts.AsNoTracking()
                .Where(r => cvIds.Contains(r.ComponentVersionId) && kinds.Contains(r.Scanner))
                .ToListAsync(ct))
            .Where(r => !backed.Contains((r.ComponentVersionId, r.Scanner)))
            .Select(FromReceipt);

        return runs.Concat(legacy)
            .Select(r => r with { Flavor = flavor.GetValueOrDefault(r.ComponentVersionId) })
            .GroupBy(r => cvs.First(c => c.Id == r.ComponentVersionId).CommitSha!)
            .ToDictionary(g => g.Key, g => new CommitScanRuns(g.Key,
                g.OrderByDescending(r => r.CompletedAt).ToList()));
    }

    /// <summary>
    /// One run's receipt, scoped to <paramref name="projectId"/> (a run id from another project is null).
    /// <paramref name="runId"/> may also be a receipt id, for a receipt no run backs.
    /// </summary>
    public async Task<ScanReceiptView?> ReceiptAsync(Guid projectId, Guid runId, CancellationToken ct = default)
    {
        var run = await db.ScanRuns.AsNoTracking()
            .Where(r => r.Id == runId && r.ComponentVersion!.ProjectId == projectId)
            .Select(r => new { Run = r, r.ComponentVersion!.CommitSha, r.ComponentVersion.Flavor })
            .FirstOrDefaultAsync(ct);

        RunRow row;
        string? sha;
        if (run is not null)
        {
            var r = run.Run;
            row = new RunRow(r.Id, r.ComponentVersionId, run.Flavor, r.Scanner, r.Status, r.StartedAt, r.CompletedAt,
                r.FindingsCount, r.ToolName, r.ToolVersion, r.Notes, r.ExitCode, r.CommandLine, r.AdvisorySource,
                r.PackagesScanned, r.Ecosystems, r.ReportedAdvisories, r.RawReportArtifactId != null, r.RawOutputPruned, false);
            sha = run.CommitSha;
        }
        else
        {
            var receipt = await db.ScanRunReceipts.AsNoTracking()
                .Where(x => x.Id == runId && x.ComponentVersion!.ProjectId == projectId)
                .Select(x => new { Receipt = x, x.ComponentVersion!.CommitSha, x.ComponentVersion.Flavor })
                .FirstOrDefaultAsync(ct);
            if (receipt is null) return null;
            row = FromReceipt(receipt.Receipt) with { Flavor = receipt.Flavor };
            sha = receipt.CommitSha;
        }

        // First/last seen of each advisory on this commit, across all its runs of this scanner.
        var history = sha is null
            ? null
            : (await CommitRunsAsync(projectId, [sha], [row.Scanner], ct)).GetValueOrDefault(sha);

        if (run?.Run.RawReportArtifactId is not { } artifactId)
            return new ScanReceiptView(row, sha, null, null, null, MissingReason(row), history);

        var art = await db.RawReportArtifacts.AsNoTracking().FirstOrDefaultAsync(a => a.Id == artifactId, ct);
        if (art is null)
            return new ScanReceiptView(row, sha, null, null, null, "The raw output was removed by retention.", history);

        var rawRef = new RawOutputRef(art.Id, art.ComponentVersionId, art.FileName, art.Format, art.Sha256, art.SizeBytes, art.CompressedBytes.Length);
        OsvScanReport? report = null;
        string? parseError = null;
        if (art.Format == OsvScannerJson.Format)
        {
            try { report = OsvScannerJson.Parse(Gunzip(art.CompressedBytes)); }
            catch (OsvScannerJson.MalformedException ex) { parseError = ex.Message; }
        }
        return new ScanReceiptView(row, sha, rawRef, report, parseError, null, history);
    }

    private static string MissingReason(RunRow r) =>
        r.RawOutputPruned
            ? $"Raw output pruned: it is kept for the newest {Retention.ScanRunRetention.RawOutputRunsKept} runs of a scanner on a build."
            : "Raw output not retained for this scan — the producer sent only the summary (every scan before raw receipts were kept, and any scanner that doesn't send one).";

    private static RunRow FromReceipt(ScanRunReceipt r) =>
        new(r.Id, r.ComponentVersionId, null, r.Scanner, r.Status, r.StartedAt, r.CompletedAt, r.FindingsCount,
            r.ToolName, r.ToolVersion, r.Notes, null, null, null, null, null, null, false, false, true);

    private static byte[] Gunzip(byte[] compressed)
    {
        using var input = new MemoryStream(compressed);
        using var gz = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        gz.CopyTo(output);
        return output.ToArray();
    }
}

/// <summary>One scan run, as the history and the receipt view show it.</summary>
/// <param name="IsLegacyReceipt">A receipt with no run record behind it; <see cref="Id"/> is the receipt's id.</param>
public sealed record RunRow(
    Guid Id, Guid ComponentVersionId, string? Flavor, ScannerKind Scanner, ScanRunStatus Status,
    DateTimeOffset StartedAt, DateTimeOffset CompletedAt, int FindingsCount,
    string? ToolName, string? ToolVersion, string? Notes, int? ExitCode, string? CommandLine, string? AdvisorySource,
    int? PackagesScanned, string? Ecosystems, IReadOnlyList<string>? ReportedAdvisories,
    bool HasRawOutput, bool RawOutputPruned, bool IsLegacyReceipt)
{
    public TimeSpan? Duration => CompletedAt > StartedAt ? CompletedAt - StartedAt : null;
    public bool Clean => Status == ScanRunStatus.Succeeded && FindingsCount == 0;
}

/// <summary>When an advisory (in a package version) was first and last reported on a commit.</summary>
public sealed record AdvisorySighting(string Key, DateTimeOffset FirstSeen, DateTimeOffset LastSeen, bool InLatest);

/// <summary>A commit's runs of a scanner, newest first, and what they add up to.</summary>
public sealed record CommitScanRuns(string CommitSha, IReadOnlyList<RunRow> Runs)
{
    public DateTimeOffset First => Runs[^1].CompletedAt;
    public DateTimeOffset Last => Runs[0].CompletedAt;

    /// <summary>
    /// Per advisory, from the runs that recorded what they reported (runs without raw output can't say).
    /// "First seen" is the earliest such run that reported it — when we first knew, which is what a
    /// POA&amp;M clock should run from.
    /// </summary>
    public IReadOnlyList<AdvisorySighting> Sightings
    {
        get
        {
            var known = Runs.Where(r => r.ReportedAdvisories is not null).ToList();
            if (known.Count == 0) return [];
            var latest = known[0].ReportedAdvisories!.ToHashSet(StringComparer.Ordinal);
            return known
                .SelectMany(r => r.ReportedAdvisories!.Select(k => (Key: k, At: r.CompletedAt)))
                .GroupBy(x => x.Key, StringComparer.Ordinal)
                .Select(g => new AdvisorySighting(g.Key, g.Min(x => x.At), g.Max(x => x.At), latest.Contains(g.Key)))
                .OrderBy(s => s.FirstSeen).ThenBy(s => s.Key, StringComparer.Ordinal)
                .ToList();
        }
    }

    /// <summary>
    /// "scanned 6× Dec 3 – Dec 8, all clean" · "scanned 4× Dec 3 – Dec 6; GHSA-… first seen Dec 5" —
    /// the line a rescanned commit's history row reads.
    /// </summary>
    public string Summary()
    {
        var n = Runs.Count;
        var span = n == 1 ? $"scanned once, {Day(Last)}" : $"scanned {n}× {Day(First)} – {Day(Last)}";
        var failed = Runs.Count(r => r.Status != ScanRunStatus.Succeeded);
        var withCves = Runs.Count(r => r.Status == ScanRunStatus.Succeeded && r.FindingsCount > 0);

        var parts = new List<string> { span };
        if (failed == 0 && withCves == 0) parts[0] += n == 1 ? ", clean" : ", all clean";
        else
        {
            if (withCves > 0) parts.Add(withCves == n ? "CVEs reported on every run" : $"CVEs reported on {withCves} of {n}");
            if (failed > 0) parts.Add($"{failed} failed");
        }

        // What changed while the code didn't: advisories that appeared after the first run that could
        // say, or that stopped being reported.
        var known = Runs.Where(r => r.ReportedAdvisories is not null).ToList();
        if (known.Count > 1)
        {
            var firstKnown = known[^1].CompletedAt;
            var appeared = Sightings.Where(s => s.FirstSeen > firstKnown).ToList();
            var cleared = Sightings.Where(s => !s.InLatest).ToList();
            if (appeared.Count > 0)
                parts.Add(appeared.Count == 1
                    ? $"{Id(appeared[0].Key)} first seen {Day(appeared[0].FirstSeen)}"
                    : $"{appeared.Count} advisories first seen after {Day(firstKnown)}");
            if (cleared.Count > 0)
                parts.Add(cleared.Count == 1
                    ? $"{Id(cleared[0].Key)} no longer reported after {Day(cleared[0].LastSeen)}"
                    : $"{cleared.Count} advisories no longer reported");
        }
        return string.Join("; ", parts);
    }

    private static string Id(string key) => key.Split(' ', 2)[0];
    private static string Day(DateTimeOffset d) => d.ToUniversalTime().ToString("MMM d", CultureInfo.InvariantCulture);
}

public sealed record RawOutputRef(Guid ArtifactId, Guid ComponentVersionId, string? FileName, string Format, string Sha256, long SizeBytes, int CompressedBytes);

/// <summary>The receipt of one scan run.</summary>
/// <param name="Raw">The stored raw output, or null — then <paramref name="RawMissingReason"/> says why.</param>
/// <param name="Report">The raw output parsed (osv-scanner JSON), when it is in a format we read.</param>
/// <param name="History">All runs of this scanner on the commit, for first-seen dates and the rescan list.</param>
public sealed record ScanReceiptView(
    RunRow Run, string? CommitSha, RawOutputRef? Raw, OsvScanReport? Report, string? ParseError,
    string? RawMissingReason, CommitScanRuns? History);
