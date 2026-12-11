using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Domain.Tests.Risk;

/// <summary>
/// TFND-321: an outdated or stale dev dependency counts a fraction of a runtime one in the
/// sbomStaleness sub-score — 0.25 unless the policy's category sets <c>devFactor</c> — over a
/// denominator that stays every component.
///
/// The load-bearing claims: an all-runtime build scores exactly as it did before the factor
/// existed (stored policies were not edited, so nothing else may move), and an all-dev build
/// scores the factor times its old contribution — which it would NOT if the denominator were
/// weighted too.
/// </summary>
public class SbomStalenessDevFactorTests
{
    // Weights from the shipped policies, unsaturated at these counts, so the sub-score is linear
    // in what is being tested rather than pinned at the clamp.
    private static RiskPolicyConfig Policy(double? devFactor = null)
    {
        var weights = new Dictionary<string, double> { ["outdated"] = 0.5, ["stale"] = 2.0 };
        if (devFactor is { } f) weights[RiskScorer.DevFactorKey] = f;
        return new RiskPolicyConfig
        {
            SchemaVersion = 2,
            Categories = new()
            {
                [RiskCategoryNames.SbomStaleness] = new() { Enabled = true, Max = 10, Weights = weights },
            },
        };
    }

    private static RiskInputs Inputs(int components, int outdated, int stale, int outdatedDev = 0, int staleDev = 0) => new(
        0, 0, 0, 0, KevListedCves: 0,
        0, 0, 0, 0, 0, 0, 0, 0,
        CoverageMeasured: true, SequenceCoveragePercent: 100,
        SbomComponents: components, SbomOutdated: outdated, SbomStale: stale,
        TestsMeasured: true, TestsTotal: 1, TestsFailed: 0,
        LicenseDenied: 0, LicenseStrongCopyleft: 0, LicenseUnknown: 0,
        RanSast: true, RanSecrets: true, RanIac: true, RanSbom: true, RanCoverage: true,
        SbomOutdatedDev: outdatedDev, SbomStaleDev: staleDev);

    private static double SubScore(RiskPolicyConfig policy, RiskInputs i) =>
        RiskScorer.Compute(policy, i).Breakdown.Single(b => b.Key == RiskCategoryNames.SbomStaleness).SubScore;

    // The formula as it stood before TFND-321, written out independently of the scorer.
    private static double Before(int components, int outdated, int stale) =>
        (double)outdated / components * 0.5 + (double)stale / components * 2.0;

    [Fact]
    public void All_runtime_scores_exactly_as_before()
    {
        var i = Inputs(100, 20, 3);

        Assert.Equal(Before(100, 20, 3), SubScore(Policy(), i));
        // And whatever the factor: with no dev component there is nothing for it to act on.
        Assert.Equal(Before(100, 20, 3), SubScore(Policy(devFactor: 0.0), i));
        Assert.Equal(Before(100, 20, 3), SubScore(Policy(devFactor: 0.9), i));
    }

    [Fact]
    public void All_dev_scores_the_default_factor_times_the_old_contribution()
    {
        var i = Inputs(100, 20, 3, outdatedDev: 20, staleDev: 3);

        Assert.Equal(0.25 * Before(100, 20, 3), SubScore(Policy(), i), precision: 12);

        // The whole score moves the same way: one category, so contribution = sub × effective max.
        var asRuntime = RiskScorer.Compute(Policy(), Inputs(100, 20, 3)).Score;
        Assert.Equal(0.25 * asRuntime, RiskScorer.Compute(Policy(), i).Score, precision: 10);
    }

    [Fact]
    public void Mixed_weighs_only_the_dev_part()
    {
        // 12 runtime + 8 dev outdated; 1 runtime + 2 dev stale.
        var i = Inputs(100, 20, 3, outdatedDev: 8, staleDev: 2);

        var expected = (12 + 0.25 * 8) / 100 * 0.5 + (1 + 0.25 * 2) / 100 * 2.0;
        Assert.Equal(expected, SubScore(Policy(), i), precision: 12);
    }

    [Fact]
    public void Key_absent_uses_the_default_and_says_so()
    {
        var t = RiskScorer.SbomStaleness(Policy().Categories[RiskCategoryNames.SbomStaleness].Weights,
            Inputs(100, 20, 3, outdatedDev: 20));

        Assert.Equal(RiskScorer.DefaultDevFactor, t.DevFactor);
        Assert.Equal(0.25, t.DevFactor);
        Assert.True(t.DevFactorDefaulted);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(0.5)]
    [InlineData(1.0)]
    public void Key_present_is_used(double factor)
    {
        var policy = Policy(devFactor: factor);
        var i = Inputs(100, 20, 3, outdatedDev: 20, staleDev: 3);

        Assert.Equal(factor * Before(100, 20, 3), SubScore(policy, i), precision: 12);

        var t = RiskScorer.SbomStaleness(policy.Categories[RiskCategoryNames.SbomStaleness].Weights, i);
        Assert.Equal(factor, t.DevFactor);
        Assert.False(t.DevFactorDefaulted);
    }

    [Fact]
    public void One_means_dev_counts_like_runtime()
    {
        var i = Inputs(100, 20, 3, outdatedDev: 11, staleDev: 1);
        Assert.Equal(Before(100, 20, 3), SubScore(Policy(devFactor: 1.0), i), precision: 12);
    }

    [Fact]
    public void The_denominator_stays_every_component()
    {
        // Weighting the denominator too would put an all-dev project right back where it was.
        var t = RiskScorer.SbomStaleness(Policy().Categories[RiskCategoryNames.SbomStaleness].Weights,
            Inputs(40, 40, 0, outdatedDev: 40));

        Assert.Equal(40, t.Components);
        Assert.Equal(10.0, t.WeightedOutdated);
        Assert.Equal(10.0 / 40 * 0.5, t.RawSubScore, precision: 12);
    }

    [Fact]
    public void The_terms_show_working_that_multiplies_out()
    {
        var t = RiskScorer.SbomStaleness(Policy().Categories[RiskCategoryNames.SbomStaleness].Weights,
            Inputs(200, 30, 6, outdatedDev: 10, staleDev: 4));

        Assert.Equal((20, 10, 30), (t.OutdatedRuntime, t.OutdatedDev, t.Outdated));
        Assert.Equal((2, 4, 6), (t.StaleRuntime, t.StaleDev, t.Stale));
        Assert.Equal(22.5, t.WeightedOutdated);
        Assert.Equal(3.0, t.WeightedStale);
        Assert.Equal((0.5, 2.0), (t.OutdatedWeight, t.StaleWeight));
        Assert.Equal(t.WeightedOutdated / t.Components * t.OutdatedWeight + t.WeightedStale / t.Components * t.StaleWeight,
            t.RawSubScore);
    }

    [Fact]
    public void No_components_scores_zero()
    {
        Assert.Equal(0, SubScore(Policy(), Inputs(0, 0, 0)));
    }

    [Fact]
    public void A_negative_factor_is_floored_at_zero()
    {
        // Otherwise an outdated dev dependency would IMPROVE the score.
        var i = Inputs(100, 20, 0, outdatedDev: 20);
        Assert.Equal(0, SubScore(Policy(devFactor: -1), i));
    }

    [Fact]
    public void Dev_counts_larger_than_the_totals_are_clamped_to_them()
    {
        // A malformed construction must not drive the runtime count negative.
        var t = RiskScorer.SbomStaleness(Policy().Categories[RiskCategoryNames.SbomStaleness].Weights,
            Inputs(100, 5, 1, outdatedDev: 9, staleDev: -3));

        Assert.Equal((0, 5), (t.OutdatedRuntime, t.OutdatedDev));
        Assert.Equal((1, 0), (t.StaleRuntime, t.StaleDev));
    }

    [Fact]
    public void Shipped_policies_carry_the_key_at_the_default()
    {
        // Scott (2026-12-11): the shipped policies state devFactor, so the policy editor shows it.
        // It must equal the scorer's fallback, or a policy seeded before the key existed and one
        // seeded after would score the same build differently.
        foreach (var policy in new[] { RiskPolicyDefaults.BuildTampStandardV1(), RiskPolicyDefaults.BuildTampFederalV1() })
        {
            var weights = policy.Categories[RiskCategoryNames.SbomStaleness].Weights;
            Assert.Equal(RiskScorer.DefaultDevFactor, weights[RiskScorer.DevFactorKey]);
            var t = RiskScorer.SbomStaleness(weights, Inputs(10, 1, 0, outdatedDev: 1));
            Assert.Equal(0.25, t.DevFactor);
            Assert.False(t.DevFactorDefaulted);
        }
    }
}
