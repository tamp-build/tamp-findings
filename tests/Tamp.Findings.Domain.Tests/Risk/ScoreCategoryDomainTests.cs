using System.Reflection;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Domain.Tests.Risk;

/// <summary>
/// The two Domain pieces get_score_category stands on (TFND-317): the list of category keys it
/// validates against, and the scorer's missing-scanner expectations it lists.
/// </summary>
public class ScoreCategoryDomainTests
{
    [Fact]
    public void All_lists_every_category_key_exactly_once()
    {
        // A key declared but not listed would be a category the agent surface calls unknown.
        var declared = typeof(RiskCategoryNames)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(declared, RiskCategoryNames.All.OrderBy(k => k, StringComparer.Ordinal).ToArray());
        Assert.Equal(RiskCategoryNames.All.Count, RiskCategoryNames.All.Distinct().Count());
    }

    private static RiskInputs Inputs(bool sast, bool secrets, bool dast) => new(
        0, 0, 0, 0, KevListedCves: 0,
        0, 0, 0, 0, 0, 0, 0, 0,
        CoverageMeasured: true, SequenceCoveragePercent: 90,
        SbomComponents: 1, SbomOutdated: 0, SbomStale: 0,
        TestsMeasured: true, TestsTotal: 1, TestsFailed: 0,
        LicenseDenied: 0, LicenseStrongCopyleft: 0, LicenseUnknown: 0,
        RanSast: sast, RanSecrets: secrets, RanIac: true, RanSbom: true, RanCoverage: true,
        RanDast: dast);

    [Fact]
    public void An_unconfigured_policy_expects_the_legacy_five_and_not_dast_or_accessibility()
    {
        var rows = RiskScorer.MissingScannerExpectations(new Dictionary<string, double>(), Inputs(false, true, false));

        Assert.Equal(7, rows.Count);
        Assert.Equal(0, rows.Single(r => r.Key == ExpectedScannerKeys.Dast).Weight);
        Assert.Equal(0, rows.Single(r => r.Key == ExpectedScannerKeys.Accessibility).Weight);
        Assert.Equal(5, rows.Count(r => r.Weight > 0));
        Assert.False(rows.Single(r => r.Key == ExpectedScannerKeys.Sast).Ran);
    }

    [Fact]
    public void The_expectations_reproduce_the_sub_score()
    {
        // The list and the number come from one derivation: one missing class of two expected,
        // weighted 3 of 4, is a sub-score of 0.75.
        var weights = new Dictionary<string, double> { ["sast"] = 3, ["secrets"] = 1, ["dast"] = 0 };
        var policy = new RiskPolicyConfig
        {
            SchemaVersion = 2,
            Categories = new() { [RiskCategoryNames.MissingScanners] = new() { Enabled = true, Max = 1, Weights = weights } },
        };
        var inputs = Inputs(sast: false, secrets: true, dast: false);

        var expected = RiskScorer.MissingScannerExpectations(weights, inputs).Where(r => r.Weight > 0).ToArray();
        var row = RiskScorer.Compute(policy, inputs).Breakdown.Single();

        Assert.Equal(2, expected.Length);
        Assert.Equal(0.75, row.SubScore, precision: 10);
        Assert.Equal(3.0 / 4.0, expected.Where(e => !e.Ran).Sum(e => e.Weight) / expected.Sum(e => e.Weight), precision: 10);
    }
}
