using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Triage;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Tests;

// TFND-278: the triage state machine and the verifiedSecrets gate's block path.
public class FindingTriageRulesTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(TriageState.Open, false)]
    [InlineData(TriageState.Acknowledged, false)]
    [InlineData(TriageState.Blocked, false)]
    [InlineData(TriageState.FalsePositive, true)]
    [InlineData(TriageState.Resolved, true)]
    [InlineData(TriageState.WontFix, true)]
    public void Which_verdicts_dismiss(TriageState state, bool dismisses) =>
        Assert.Equal(dismisses, TriageRules.Dismisses(state, null, Now));

    [Fact]
    public void A_wont_fix_stops_dismissing_on_its_expiry()
    {
        Assert.True(TriageRules.Dismisses(TriageState.WontFix, Now.AddDays(1), Now));
        Assert.False(TriageRules.Dismisses(TriageState.WontFix, Now, Now));
        // A due date on Acknowledge is a reminder, never a dismissal.
        Assert.False(TriageRules.Dismisses(TriageState.Acknowledged, Now.AddDays(1), Now));
    }

    [Theory]
    [InlineData(TriageAction.FalsePositive)]
    [InlineData(TriageAction.Acknowledge)]
    [InlineData(TriageAction.Reopen)]
    [InlineData(TriageAction.Block)]
    public void Only_a_resolve_lifts_a_block(TriageAction action) =>
        Assert.Contains("Only a Resolve", TriageRules.Refusal(TriageState.Blocked, action));

    [Fact]
    public void Resolve_is_available_from_a_block_and_from_open()
    {
        Assert.Null(TriageRules.Refusal(TriageState.Blocked, TriageAction.Resolve));
        Assert.Null(TriageRules.Refusal(TriageState.Open, TriageAction.Resolve));
    }

    [Fact]
    public void Re_marking_the_current_state_is_refused()
    {
        Assert.NotNull(TriageRules.Refusal(TriageState.Open, TriageAction.Reopen));
        Assert.NotNull(TriageRules.Refusal(TriageState.FalsePositive, TriageAction.FalsePositive));
        Assert.Null(TriageRules.Refusal(TriageState.FalsePositive, TriageAction.Reopen));
    }

    [Fact]
    public void Only_block_is_a_hardening_act() =>
        Assert.Equal([TriageAction.Block],
            Enum.GetValues<TriageAction>().Where(TriageRules.IsHardening));

    [Fact]
    public void Secrets_offer_block_and_resolve_and_sast_offers_wont_fix()
    {
        Assert.Contains(TriageAction.Block, TriageRules.ActionsFor("secrets"));
        Assert.Contains(TriageAction.Resolve, TriageRules.ActionsFor("secrets"));
        Assert.DoesNotContain(TriageAction.WontFix, TriageRules.ActionsFor("secrets"));
        Assert.Contains(TriageAction.WontFix, TriageRules.ActionsFor("sastSevere"));
        Assert.DoesNotContain(TriageAction.Block, TriageRules.ActionsFor("sastSevere"));
        Assert.Empty(TriageRules.ActionsFor("cve"));
    }

    // ------------------------------------------------------------------ the gate

    private static RiskInputs Inputs(bool ranSecrets = true, int verified = 0, params FindingBlock[] blocks) => new(
        0, 0, 0, 0, KevListedCves: 0,
        SecretsVerified: verified, SecretsUnverified: 3,
        SastCritical: 0, SastHigh: 0, SastMedium: 0, SastLow: 0,
        IacCritical: 0, IacHigh: 0,
        CoverageMeasured: true, SequenceCoveragePercent: 85,
        SbomComponents: 0, SbomOutdated: 0, SbomStale: 0,
        TestsMeasured: true, TestsTotal: 1, TestsFailed: 0,
        LicenseDenied: 0, LicenseStrongCopyleft: 0, LicenseUnknown: 0,
        RanSast: true, RanSecrets: ranSecrets, RanIac: true, RanSbom: true, RanCoverage: true,
        SecretBlocks: blocks);

    private static GateResult Gate(RiskInputs inputs, bool enabled = true)
    {
        var cfg = new ProjectGatesConfig();
        cfg.Gates[GateKeys.VerifiedSecrets] = new GateConfig { Enabled = enabled };
        return GateEvaluator.Evaluate(cfg, inputs, 10, null, null).Results.Single(r => r.Key == GateKeys.VerifiedSecrets);
    }

    private static readonly FindingBlock Block =
        new("SQLServer", "ci.yml", "alice", "leaked in a fork", Now);

    [Fact]
    public void Without_a_block_the_gate_still_counts_verified_secrets_only()
    {
        Assert.Equal(GateVerdict.Pass, Gate(Inputs()).Verdict);
        Assert.Equal(GateVerdict.Fail, Gate(Inputs(verified: 1)).Verdict);
        Assert.Equal(GateVerdict.Unknown, Gate(Inputs(ranSecrets: false)).Verdict);
        Assert.False(Gate(Inputs(verified: 1), enabled: false).Blocks);
    }

    [Fact]
    public void A_block_fails_the_gate_and_names_who_and_why()
    {
        var g = Gate(Inputs(verified: 0, blocks: Block));
        Assert.Equal(GateVerdict.Fail, g.Verdict);
        Assert.Equal("1 blocked secret", g.Observed);
        Assert.Contains("blocked by alice: leaked in a fork (SQLServer in ci.yml)", g.Reason);
        Assert.Contains("rotated or revoked", g.Reason);
    }

    [Fact]
    public void A_block_fails_the_gate_even_when_no_secret_scan_ran()
    {
        Assert.Equal(GateVerdict.Fail, Gate(Inputs(ranSecrets: false, blocks: Block)).Verdict);
    }

    [Fact]
    public void A_block_holds_a_gate_that_is_switched_off()
    {
        var g = Gate(Inputs(blocks: Block), enabled: false);
        Assert.True(g.Enabled);
        Assert.True(g.Blocks);
        Assert.Contains("the block holds it", g.Reason);
    }

    [Fact]
    public void Observed_carries_no_person_typed_text()
    {
        // The public report renders Observed verbatim (TFND-215).
        var g = Gate(Inputs(blocks: [Block, Block with { BlockedBy = "bob" }]));
        Assert.Equal("2 blocked secrets", g.Observed);
        Assert.DoesNotContain("alice", g.Observed);
    }
}
