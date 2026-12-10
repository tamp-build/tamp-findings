using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Domain.Tests;

// TFND-311: blank and whitespace-only are the same fact as absent — nobody named the
// server that attested the verdict. A stated source is kept verbatim, as evidence.
public class QualityGateSourceTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t\r\n ")]
    public void A_blank_source_is_not_stated(string? source) =>
        Assert.Null(QualityGateResult.StatedSource(source));

    [Theory]
    [InlineData("sonarcloud")]
    [InlineData("sonarcloud:tamp-build_tamp-findings")]
    [InlineData("sonarqube:lab")]
    [InlineData(" sonarqube:lab ")]
    public void A_stated_source_is_returned_verbatim(string source) =>
        Assert.Equal(source, QualityGateResult.StatedSource(source));
}
