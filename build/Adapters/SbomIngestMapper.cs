using Tamp.Findings.Build.Ingest;
using Tamp.Findings.Domain.Values;
using Tamp.Sbom;

namespace Tamp.Findings.Build.Adapters;

// Maps a parsed Tamp.Sbom CycloneDxBom → SbomIngestRequestDto. Folds the
// top-level CycloneDX Vulnerabilities array into per-component vuln
// lists by joining via affects.ref → component.bom-ref. CVE enrichment
// from a separate scanner (Grype) goes via a follow-up /ingest/sbom
// re-upload that supplies the vulnerabilities arrays.
public static class SbomIngestMapper
{
    public static SbomIngestRequestDto Map(CycloneDxBom bom, IngestBuildContext ctx)
    {
        var refToVulns = BuildRefToVulnsIndex(bom);
        var devOnly = DevOnlyPurls(bom);

        var components = new List<SbomComponentDto>();
        if (bom.Components is not null)
        {
            foreach (var c in bom.Components)
            {
                if (string.IsNullOrWhiteSpace(c.Purl)) continue;

                var vulns = c.BomRef is not null && refToVulns.TryGetValue(c.BomRef, out var list)
                    ? list
                    : [];

                // TFND-21: collapse CycloneDX hashes (list of {alg, content})
                // into algorithm→value map. Same algorithm appearing twice on
                // one component is ignored after the first hit.
                Dictionary<string, string>? hashes = null;
                if (c.Hashes is { Count: > 0 })
                {
                    hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var h in c.Hashes)
                    {
                        if (string.IsNullOrWhiteSpace(h.Alg) || string.IsNullOrWhiteSpace(h.Content)) continue;
                        if (!hashes.ContainsKey(h.Alg)) hashes[h.Alg] = h.Content;
                    }
                }

                components.Add(new SbomComponentDto(
                    Purl: c.Purl,
                    Name: string.IsNullOrWhiteSpace(c.Name) ? "(unnamed)" : c.Name,
                    Version: string.IsNullOrWhiteSpace(c.Version) ? "(unversioned)" : c.Version,
                    Kind: c.Type,
                    License: c.Licenses?.FirstOrDefault()?.License?.Id
                          ?? c.Licenses?.FirstOrDefault()?.License?.Name
                          ?? c.Licenses?.FirstOrDefault()?.Expression,
                    Vulnerabilities: vulns,
                    Hashes: hashes,
                    DevDependency: devOnly.Contains(c.Purl)));
            }
        }

        var dependencies = new List<SbomDependencyDto>();
        if (bom.Dependencies is not null && bom.Components is not null)
        {
            var refToPurl = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var c in bom.Components)
            {
                if (string.IsNullOrWhiteSpace(c.BomRef) || string.IsNullOrWhiteSpace(c.Purl)) continue;
                refToPurl[c.BomRef] = c.Purl;
            }

            foreach (var d in bom.Dependencies)
            {
                if (string.IsNullOrWhiteSpace(d.Ref)) continue;
                if (!refToPurl.TryGetValue(d.Ref, out var parentPurl)) continue;
                if (d.DependsOn is null) continue;
                foreach (var childRef in d.DependsOn)
                {
                    if (string.IsNullOrWhiteSpace(childRef)) continue;
                    if (!refToPurl.TryGetValue(childRef, out var childPurl)) continue;
                    dependencies.Add(new SbomDependencyDto(parentPurl, childPurl));
                }
            }
        }

        return new SbomIngestRequestDto(
            Client: ctx.Client,
            Project: ctx.Project,
            Component: ctx.Component,
            ComponentKind: ctx.ComponentKind,
            Flavor: ctx.Flavor,
            Version: ctx.Version,
            CommitSha: ctx.CommitSha,
            Branch: ctx.Branch,
            BuildId: ctx.BuildId,
            PullRequestRef: ctx.PullRequestRef,
            SerialNumber: bom.SerialNumber,
            SpecVersion: bom.SpecVersion,
            // Tamp.Sbom's minimal CycloneDxMetadata doesn't expose the tools
            // array — TFND-21 captures hashes today, metadata.tools is
            // gated on a future Tamp.Sbom expose (TODO(TAM-NNN): widen
            // CycloneDxMetadata to include Tools list/object).
            ToolName: null,
            ToolVersion: null,
            Components: components,
            Dependencies: dependencies,
            Actor: ctx.Actor);
    }

    // TFND-275: Syft cannot tell a test project from a shipping one, but it does say
    // WHERE it found each package — one `syft:location:N:path` per lock file, and a
    // package seen in several lock files is emitted once per location. A purl is
    // dev-only when EVERY place it was found is a test project or the build
    // orchestrator itself; one sighting in a shipping project's lock file keeps it a
    // shipped dependency. A component with no location at all is left shipped too —
    // the default must be the strict reading.
    // Repo-layout knowledge (tests/, *.Tests, build/) is why this lives here, in the
    // producer, rather than in findings.
    private static HashSet<string> DevOnlyPurls(CycloneDxBom bom)
    {
        var locations = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var c in bom.Components ?? [])
        {
            if (string.IsNullOrWhiteSpace(c.Purl)) continue;
            if (!locations.TryGetValue(c.Purl, out var list)) locations[c.Purl] = list = [];
            foreach (var p in c.Properties ?? [])
                if (p.Name is { } n && n.StartsWith("syft:location:", StringComparison.Ordinal)
                    && n.EndsWith(":path", StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(p.Value))
                    list.Add(p.Value);
        }
        return locations
            .Where(kv => kv.Value.Count > 0 && kv.Value.All(IsDevLocation))
            .Select(kv => kv.Key)
            .ToHashSet(StringComparer.Ordinal);
    }

    private static bool IsDevLocation(string path)
    {
        var segments = path.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length < 2) return false;   // a root-level lock file belongs to the whole repo
        if (segments[0].ToLowerInvariant() is "tests" or "test" or "build") return true;
        // Every directory segment except the file itself.
        return segments[..^1].Any(s => s.EndsWith(".Tests", StringComparison.OrdinalIgnoreCase)
                                    || s.EndsWith(".Test", StringComparison.OrdinalIgnoreCase));
    }

    private static Dictionary<string, List<VulnerabilityDto>> BuildRefToVulnsIndex(CycloneDxBom bom)
    {
        var map = new Dictionary<string, List<VulnerabilityDto>>(StringComparer.Ordinal);
        if (bom.Vulnerabilities is null) return map;

        foreach (var v in bom.Vulnerabilities)
        {
            if (string.IsNullOrWhiteSpace(v.Id)) continue;
            var sourceName = v.Source?.Name;
            var dto = new VulnerabilityDto(
                AdvisoryId: v.Id,
                Severity: MapSeverity(v.Ratings),
                Title: v.Description,
                Description: v.Detail ?? v.Description,
                FixedInVersion: null, // CycloneDX doesn't carry a single "fixedIn"; populate later via VEX/Affects analysis
                ReferenceUrl: v.Source?.Url,
                Source: InferScanner(sourceName));

            if (v.Affects is null) continue;
            foreach (var a in v.Affects)
            {
                if (string.IsNullOrWhiteSpace(a.Ref)) continue;
                if (!map.TryGetValue(a.Ref, out var list))
                {
                    list = [];
                    map[a.Ref] = list;
                }
                list.Add(dto);
            }
        }
        return map;
    }

    private static Severity MapSeverity(IReadOnlyList<CycloneDxVulnerabilityRating>? ratings)
    {
        if (ratings is null) return Severity.Info;
        // Use the highest-severity rating across providers.
        var max = Severity.Info;
        foreach (var r in ratings)
        {
            var mapped = r.Severity switch
            {
                CycloneDxSeverity.Critical => Severity.Critical,
                CycloneDxSeverity.High => Severity.High,
                CycloneDxSeverity.Medium => Severity.Medium,
                CycloneDxSeverity.Low => Severity.Low,
                CycloneDxSeverity.Info => Severity.Info,
                _ => Severity.Info,
            };
            if (mapped > max) max = mapped;
        }
        return max;
    }

    private static ScannerKind InferScanner(string? sourceName)
    {
        if (string.IsNullOrWhiteSpace(sourceName)) return ScannerKind.Unknown;
        var n = sourceName.ToLowerInvariant();
        if (n.Contains("osv")) return ScannerKind.OsvScanner;
        if (n.Contains("trivy")) return ScannerKind.Trivy;
        if (n.Contains("grype")) return ScannerKind.Grype;
        if (n.Contains("github") || n.Contains("ghsa")) return ScannerKind.Unknown;
        return ScannerKind.Unknown;
    }
}
