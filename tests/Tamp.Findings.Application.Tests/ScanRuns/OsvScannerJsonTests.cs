using System.Text;
using Tamp.Findings.Application.ScanRuns;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Tests.ScanRuns;

// TFND-272: osv-scanner's JSON is the receipt of an SCA run. Shapes taken from osv-scanner 2.3.8
// `scan source --format json --all-packages` output.
public class OsvScannerJsonTests
{
    internal const string Vulnerable = """
        {
          "results": [
            {
              "source": { "path": "/work/artifacts/security/tamp.findings.cdx.json", "type": "sbom" },
              "packages": [
                { "package": { "name": "Humanizer.Core", "version": "2.14.1", "ecosystem": "NuGet" } },
                {
                  "package": { "name": "Newtonsoft.Json", "version": "12.0.1", "ecosystem": "NuGet" },
                  "vulnerabilities": [
                    { "id": "GHSA-5crp-9r3c-p9vr", "aliases": ["CVE-2024-21907"], "summary": "Improper Handling of Exceptional Conditions",
                      "database_specific": { "severity": "HIGH" } }
                  ],
                  "groups": [ { "ids": ["GHSA-5crp-9r3c-p9vr"], "aliases": ["CVE-2024-21907", "GHSA-5crp-9r3c-p9vr"], "max_severity": "7.5" } ]
                },
                { "package": { "name": "left-pad", "version": "1.3.0", "ecosystem": "npm" } }
              ]
            }
          ],
          "experimental_config": { "licenses": { "summary": false, "allowlist": null } }
        }
        """;

    internal const string Clean = """
        { "results": [ { "source": { "path": "sbom.cdx.json", "type": "sbom" },
          "packages": [ { "package": { "name": "Humanizer.Core", "version": "2.14.1", "ecosystem": "NuGet" } } ] } ] }
        """;

    private static OsvScanReport Parse(string json) => OsvScannerJson.Parse(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void Lists_every_package_checked_not_only_the_hits()
    {
        var r = Parse(Vulnerable);
        Assert.Equal(3, r.Packages.Count);
        Assert.Equal("NuGet 2 · npm 1", r.EcosystemSummary);
        Assert.Equal(["/work/artifacts/security/tamp.findings.cdx.json"], r.Sources);
    }

    [Fact]
    public void Reads_each_vulnerability_with_aliases_band_and_cvss()
    {
        var (pkg, v) = Assert.Single(Parse(Vulnerable).Reported);
        Assert.Equal("Newtonsoft.Json", pkg.Name);
        Assert.Equal("GHSA-5crp-9r3c-p9vr", v.Id);
        Assert.Equal(["CVE-2024-21907"], v.Aliases);
        Assert.Equal("HIGH", v.Severity);
        Assert.Equal("7.5", v.Cvss);
    }

    [Fact]
    public void Advisory_keys_name_the_package_version()
    {
        Assert.Equal(["GHSA-5crp-9r3c-p9vr Newtonsoft.Json@12.0.1"], Parse(Vulnerable).AdvisoryKeys());
        Assert.Empty(Parse(Clean).AdvisoryKeys());
    }

    [Fact]
    public void Null_results_is_a_scan_that_found_no_packages() =>
        Assert.Empty(Parse("""{ "results": null }""").Packages);

    [Theory]
    [InlineData("not json")]
    [InlineData("""{ "runs": [] }""")]
    [InlineData("""{ "results": 5 }""")]
    [InlineData("[]")]
    public void Anything_else_is_malformed(string json) =>
        Assert.Throws<OsvScannerJson.MalformedException>(() => Parse(json));
}

// The rescan summary a commit's history row reads, and first/last seen per advisory.
public class CommitScanRunsTests
{
    private static readonly DateTimeOffset Dec3 = new(2026, 12, 3, 8, 27, 0, TimeSpan.Zero);

    private static RunRow Run(int day, int findings = 0, List<string>? advisories = null, ScanRunStatus status = ScanRunStatus.Succeeded) =>
        new(Guid.NewGuid(), Guid.NewGuid(), "net10", ScannerKind.OsvScanner, status, Dec3.AddDays(day), Dec3.AddDays(day).AddSeconds(4),
            findings, "osv-scanner", "2.3.8", null, 0, null, null, 160, "NuGet 160", advisories, true, false, false);

    private static CommitScanRuns Of(params RunRow[] oldestFirst) =>
        new("cd37b54", oldestFirst.Reverse().ToList());

    [Fact]
    public void Six_clean_rescans_read_as_one_line() =>
        Assert.Equal("scanned 6× Dec 3 – Dec 8, all clean",
            Of(Run(0, advisories: []), Run(1, advisories: []), Run(2, advisories: []), Run(3, advisories: []), Run(4, advisories: []), Run(5, advisories: [])).Summary());

    [Fact]
    public void A_single_scan_says_once() =>
        Assert.Equal("scanned once, Dec 3, clean", Of(Run(0)).Summary());

    [Fact]
    public void An_advisory_published_after_the_code_shipped_is_dated_by_the_first_run_that_saw_it()
    {
        const string key = "GHSA-aaaa-bbbb-cccc Foo@1.0.0";
        var runs = Of(Run(0, advisories: []), Run(1, advisories: []), Run(2, 1, [key]), Run(3, 1, [key]));

        Assert.Equal("scanned 4× Dec 3 – Dec 6; CVEs reported on 2 of 4; GHSA-aaaa-bbbb-cccc first seen Dec 5", runs.Summary());
        var s = Assert.Single(runs.Sightings);
        Assert.Equal(Dec3.AddDays(2).AddSeconds(4), s.FirstSeen);
        Assert.Equal(Dec3.AddDays(3).AddSeconds(4), s.LastSeen);
        Assert.True(s.InLatest);
    }

    [Fact]
    public void An_advisory_that_stops_being_reported_says_so()
    {
        const string key = "GHSA-aaaa-bbbb-cccc Foo@1.0.0";
        var runs = Of(Run(0, 1, [key]), Run(1, advisories: []));
        Assert.Contains("GHSA-aaaa-bbbb-cccc no longer reported after Dec 3", runs.Summary());
        Assert.False(Assert.Single(runs.Sightings).InLatest);
    }

    [Fact]
    public void Runs_without_raw_output_cannot_date_an_advisory()
    {
        // Pre-TFND-272 runs carry no advisory list: unknown, not "nothing reported".
        var runs = Of(Run(0, 2), Run(1, 2));
        Assert.Empty(runs.Sightings);
        Assert.Equal("scanned 2× Dec 3 – Dec 4; CVEs reported on every run", runs.Summary());
    }

    [Fact]
    public void A_failed_run_is_counted_not_called_clean() =>
        Assert.Equal("scanned 2× Dec 3 – Dec 4; 1 failed", Of(Run(0), Run(1, status: ScanRunStatus.Failed)).Summary());
}
