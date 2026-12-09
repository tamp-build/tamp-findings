using System.Text.Json;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Build.Adapters;

// The osv-scanner run as a receipt (TFND-272). The SARIF the pipeline produces lists only hits, so a
// clean scan left nothing that could say which packages it checked or against what; and the receipt
// was dated by the SARIF's mtime with Started == Completed. SecurityScanCveSbom now also writes
// osv-scanner's JSON (every package, with --all-packages) plus this sidecar of what the wrapper can't
// report itself: real start/end, exit code, the command line and the advisory source. Ingest attaches
// both to the OsvScanner receipt; the server stores the JSON as the run's raw output and parses it.
public static class OsvScannerRunReceipt
{
    public const string RawFormat = "osv-json";

    // osv-scanner queries the OSV API live unless told to use a local database; with --data-source
    // deps.dev (the default) it resolves transitive versions through deps.dev first.
    public const string LiveAdvisorySource = "osv.dev API (live query)";

    public sealed record Sidecar(
        DateTimeOffset StartedAt, DateTimeOffset CompletedAt, int ExitCode, string CommandLine, string? ToolVersion, string AdvisorySource);

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static void Write(string path, Sidecar sidecar) => File.WriteAllText(path, JsonSerializer.Serialize(sidecar, Json));

    public static Sidecar? Read(string path)
    {
        if (!File.Exists(path)) return null;
        try { return JsonSerializer.Deserialize<Sidecar>(File.ReadAllText(path)); }
        catch (JsonException) { return null; }
    }

    // Exit codes, per osv-scanner: 0 no vulnerabilities, 1 vulnerabilities found — both a completed scan.
    // Anything else (127 general error, 128 no packages, …) is a scan that did not complete.
    public static bool Completed(int exitCode) => exitCode is 0 or 1;

    // Folds the JSON run into the receipts already built from SARIF. Keeps the SARIF's findings count
    // and tool version; takes the run's real times, exit code and raw output. With no SARIF receipt
    // (the SARIF leg failed) the JSON run still makes one, so the scan is not reported as never run.
    public static List<ScanRunReceiptDto> Attach(List<ScanRunReceiptDto> receipts, string jsonPath, string sidecarPath)
    {
        var sidecar = Read(sidecarPath);
        if (sidecar is null) return receipts;
        var raw = File.Exists(jsonPath) ? File.ReadAllBytes(jsonPath) : null;

        var notes = $"db={sidecar.AdvisorySource}; queried={sidecar.CompletedAt.ToUniversalTime():yyyy-MM-ddTHH:mm:ssZ}";
        var status = Completed(sidecar.ExitCode) ? ScanRunStatus.Succeeded : ScanRunStatus.Failed;

        var i = receipts.FindIndex(r => r.Scanner == ScannerKind.OsvScanner);
        var baseReceipt = i >= 0
            ? receipts[i]
            : new ScanRunReceiptDto(ScannerKind.OsvScanner, status, sidecar.StartedAt, sidecar.CompletedAt,
                0, "osv-scanner", sidecar.ToolVersion, null);

        var enriched = baseReceipt with
        {
            Status = status == ScanRunStatus.Failed ? status : baseReceipt.Status,
            StartedAt = sidecar.StartedAt,
            CompletedAt = sidecar.CompletedAt,
            ToolVersion = baseReceipt.ToolVersion ?? sidecar.ToolVersion,
            Notes = baseReceipt.Notes is { Length: > 0 } n ? $"{n}; {notes}" : notes,
            ExitCode = sidecar.ExitCode,
            CommandLine = sidecar.CommandLine,
            AdvisorySource = sidecar.AdvisorySource,
            RawOutputBase64 = raw is null ? null : Convert.ToBase64String(raw),
            RawFormat = raw is null ? null : RawFormat,
            RawFileName = raw is null ? null : Path.GetFileName(jsonPath),
        };

        var result = new List<ScanRunReceiptDto>(receipts);
        if (i >= 0) result[i] = enriched; else result.Add(enriched);
        return result;
    }
}
