using System.Text.Json;

namespace Tamp.Findings.Application.ScanRuns;

/// <summary>
/// Reads osv-scanner's native JSON output (<c>--format json --all-packages</c>), the raw receipt of an
/// SCA run (TFND-272). Chosen over the SARIF because the SARIF lists only hits: a clean SARIF is nearly
/// empty and cannot answer "which packages did it check?". The JSON lists every package scanned, the
/// lockfile/SBOM it came from, and per-vulnerability aliases and severity.
///
/// Parsed on the server, from the stored bytes, both at ingest (to lift a summary onto the run) and when
/// the receipt view opens — the raw file stays the source of truth, nothing here is persisted twice.
/// </summary>
public static class OsvScannerJson
{
    /// <summary>The format tag stored on the raw artifact and sent by producers.</summary>
    public const string Format = "osv-json";

    public sealed class MalformedException(string why) : Exception(why);

    public static OsvScanReport Parse(byte[] json)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 }); }
        catch (JsonException ex) { throw new MalformedException(ex.Message); }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("results", out var results))
                throw new MalformedException("not osv-scanner JSON: no top-level \"results\"");
            // osv-scanner writes "results": null when it found no packages at all.
            if (results.ValueKind == JsonValueKind.Null) return new OsvScanReport([], []);
            if (results.ValueKind != JsonValueKind.Array)
                throw new MalformedException("not osv-scanner JSON: \"results\" is not an array");

            var sources = new List<string>();
            var packages = new List<OsvScannedPackage>();
            foreach (var result in results.EnumerateArray())
            {
                var source = result.TryGetProperty("source", out var s) ? Str(s, "path") : null;
                if (source is not null) sources.Add(source);
                if (!result.TryGetProperty("packages", out var pkgs) || pkgs.ValueKind != JsonValueKind.Array) continue;

                foreach (var p in pkgs.EnumerateArray())
                {
                    if (!p.TryGetProperty("package", out var info)) continue;
                    var vulns = new List<OsvReportedVuln>();
                    if (p.TryGetProperty("vulnerabilities", out var vs) && vs.ValueKind == JsonValueKind.Array)
                    {
                        var groupSeverity = GroupSeverities(p);
                        foreach (var v in vs.EnumerateArray())
                        {
                            var id = Str(v, "id");
                            if (id is null) continue;
                            var aliases = v.TryGetProperty("aliases", out var a) && a.ValueKind == JsonValueKind.Array
                                ? a.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToArray()
                                : [];
                            var severity = v.TryGetProperty("database_specific", out var ds) ? Str(ds, "severity") : null;
                            groupSeverity.TryGetValue(id, out var cvss);
                            vulns.Add(new OsvReportedVuln(id, aliases, severity, cvss, Str(v, "summary")));
                        }
                    }
                    packages.Add(new OsvScannedPackage(
                        Str(info, "name") ?? "?", Str(info, "version") ?? "", Str(info, "ecosystem") ?? "unknown", source, vulns));
                }
            }
            return new OsvScanReport(sources, packages);
        }
    }

    // groups[].max_severity is the CVSS base score osv-scanner computed for each id it grouped.
    private static Dictionary<string, string> GroupSeverities(JsonElement package)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!package.TryGetProperty("groups", out var groups) || groups.ValueKind != JsonValueKind.Array) return map;
        foreach (var g in groups.EnumerateArray())
        {
            var max = Str(g, "max_severity");
            if (string.IsNullOrEmpty(max) || !g.TryGetProperty("ids", out var ids) || ids.ValueKind != JsonValueKind.Array) continue;
            foreach (var id in ids.EnumerateArray())
                if (id.ValueKind == JsonValueKind.String) map[id.GetString()!] = max;
        }
        return map;
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;
}

/// <summary>An osv-scanner run as its JSON reports it: the inputs it read and every package it checked.</summary>
public sealed record OsvScanReport(IReadOnlyList<string> Sources, IReadOnlyList<OsvScannedPackage> Packages)
{
    public IEnumerable<(OsvScannedPackage Package, OsvReportedVuln Vuln)> Reported =>
        Packages.SelectMany(p => p.Vulnerabilities.Select(v => (p, v)));

    /// <summary>"NuGet 160 · npm 3", largest first.</summary>
    public string EcosystemSummary => string.Join(" · ", Packages
        .GroupBy(p => p.Ecosystem, StringComparer.OrdinalIgnoreCase)
        .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.Ordinal)
        .Select(g => $"{g.Key} {g.Count()}"));

    /// <summary>The keys stored on <c>ScanRun.ReportedAdvisories</c>: "&lt;id&gt; &lt;package&gt;@&lt;version&gt;".</summary>
    public List<string> AdvisoryKeys() => Reported
        .Select(r => AdvisoryKey(r.Vuln.Id, r.Package.Name, r.Package.Version))
        .Distinct(StringComparer.Ordinal)
        .OrderBy(k => k, StringComparer.Ordinal)
        .ToList();

    public static string AdvisoryKey(string id, string package, string version) => $"{id} {package}@{version}";
}

public sealed record OsvScannedPackage(
    string Name, string Version, string Ecosystem, string? Source, IReadOnlyList<OsvReportedVuln> Vulnerabilities);

/// <param name="Severity">The advisory database's band (GHSA: LOW/MODERATE/HIGH/CRITICAL), when it gives one.</param>
/// <param name="Cvss">osv-scanner's computed max CVSS base score for the id, when it has one.</param>
public sealed record OsvReportedVuln(string Id, IReadOnlyList<string> Aliases, string? Severity, string? Cvss, string? Summary);
