using Tamp.Findings.Application.Risk;

namespace Tamp.Findings.Application.Tests;

// TFND-271: the CVE page states what a "0 CVEs" spans, by package ecosystem.
public class EcosystemOfTests
{
    [Theory]
    [InlineData("pkg:nuget/Newtonsoft.Json@13.0.3", "nuget")]
    [InlineData("pkg:NPM/%40scope/name@1.0.0", "npm")]
    [InlineData("pkg:github/actions/checkout@v4", "github")]
    [InlineData("pkg:nuget/Tamp.Findings.Domain", "nuget")]
    [InlineData("not-a-purl", "other")]
    [InlineData("pkg:", "other")]
    [InlineData(null, "other")]
    public void Reads_the_purl_type(string? purl, string expected) =>
        Assert.Equal(expected, CategoryFindingsQuery.EcosystemOf(purl));
}
