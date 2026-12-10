using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Domain.Tests;

// TFND-310: the kevExposure and unauthorizedComponent gates only pass on a CURRENT feed. The first
// half of this file is the promise that matters most — on an instance whose feeds sync normally,
// nothing about either verdict changes.
public class FeedGateTests
{
    private static readonly FeedReading Stale = new(false, "the KEV feed has never synced or been imported");

    private static ProjectGatesConfig Gates()
    {
        var cfg = new ProjectGatesConfig();
        cfg.Gates[GateKeys.KevExposure] = new GateConfig { Enabled = true, Threshold = 0 };
        cfg.Gates[GateKeys.UnauthorizedComponent] = new GateConfig { Enabled = true, Threshold = 0 };
        return cfg;
    }

    private static RiskInputs Inputs(int kev = 0, int unauthorized = 0, bool ranSca = true, bool ranSbom = true,
        FeedReading? kevFeed = null, FeedReading? malFeed = null) => new(
        0, 0, 0, 0, KevListedCves: kev,
        SecretsVerified: 0, SecretsUnverified: 0,
        SastCritical: 0, SastHigh: 0, SastMedium: 0, SastLow: 0,
        IacCritical: 0, IacHigh: 0,
        CoverageMeasured: true, SequenceCoveragePercent: 85,
        SbomComponents: 10, SbomOutdated: 0, SbomStale: 0,
        TestsMeasured: true, TestsTotal: 10, TestsFailed: 0,
        LicenseDenied: 0, LicenseStrongCopyleft: 0, LicenseUnknown: 0,
        RanSast: true, RanSecrets: true, RanIac: true, RanSbom: ranSbom, RanCoverage: true, RanSca: ranSca,
        UnauthorizedComponents: unauthorized, KevFeed: kevFeed, MaliciousPackageFeed: malFeed);

    private static GateResult Run(RiskInputs i, string key) =>
        GateEvaluator.Evaluate(Gates(), i, 1, null, null).Results.Single(r => r.Key == key);

    [Theory]
    [InlineData(0, 0)]
    [InlineData(3, 2)]
    public void A_current_feed_changes_nothing(int kev, int unauthorized)
    {
        // Byte-identical to a caller that never mentions feeds (every pre-TFND-310 construction).
        foreach (var key in new[] { GateKeys.KevExposure, GateKeys.UnauthorizedComponent })
        {
            var before = Run(Inputs(kev, unauthorized), key);
            var after = Run(Inputs(kev, unauthorized, kevFeed: FeedReading.Ok, malFeed: FeedReading.Ok), key);
            Assert.Equal(before, after);
        }
        Assert.Equal(kev == 0 ? GateVerdict.Pass : GateVerdict.Fail, Run(Inputs(kev, unauthorized, kevFeed: FeedReading.Ok), GateKeys.KevExposure).Verdict);
    }

    [Fact]
    public void Zero_kev_matches_against_a_feed_that_is_not_current_is_unknown_never_pass()
    {
        var r = Run(Inputs(kevFeed: Stale), GateKeys.KevExposure);
        Assert.Equal(GateVerdict.Unknown, r.Verdict);
        Assert.Equal("0 KEV-listed CVEs · feed not current", r.Observed);
        Assert.Contains("never synced", r.Reason);
    }

    [Fact]
    public void A_kev_match_still_fails_whatever_the_feed_state()
    {
        var current = Run(Inputs(kev: 2), GateKeys.KevExposure);
        var stale = Run(Inputs(kev: 2, kevFeed: Stale), GateKeys.KevExposure);
        Assert.Equal(GateVerdict.Fail, stale.Verdict);
        Assert.Equal(current, stale);
    }

    [Fact]
    public void No_sca_scan_stays_the_scan_unknown_not_the_feed_one()
    {
        var r = Run(Inputs(ranSca: false, kevFeed: Stale), GateKeys.KevExposure);
        Assert.Equal(GateVerdict.Unknown, r.Verdict);
        Assert.Contains("no dependency (SCA) scan", r.Observed);
    }

    [Fact]
    public void A_clean_sbom_against_a_malicious_feed_that_is_not_current_is_unknown()
    {
        var r = Run(Inputs(malFeed: new FeedReading(false, "the malicious-package feed is turned off on this instance")), GateKeys.UnauthorizedComponent);
        Assert.Equal(GateVerdict.Unknown, r.Verdict);
        Assert.Contains("turned off", r.Reason);
        // The KEV gate does not read the malicious feed.
        Assert.Equal(GateVerdict.Pass, Run(Inputs(malFeed: Stale), GateKeys.KevExposure).Verdict);
    }

    [Fact]
    public void A_banned_component_still_fails_with_the_feed_off()
    {
        var r = Run(Inputs(unauthorized: 1, malFeed: Stale), GateKeys.UnauthorizedComponent);
        Assert.Equal(GateVerdict.Fail, r.Verdict);
    }

    [Fact]
    public void The_descriptions_say_a_feed_that_is_not_current_is_unanswerable()
    {
        Assert.Contains("KEV feed", GateEvaluator.Describe(GateKeys.KevExposure));
        Assert.Contains("Unknown while that feed", GateEvaluator.Describe(GateKeys.UnauthorizedComponent));
    }
}
