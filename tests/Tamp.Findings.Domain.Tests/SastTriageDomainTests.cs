using Tamp.Findings.Domain.Code;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Triage;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Tests;

// TFND-277: SAST triage — the action set, the gates' "N dismissed", and where a rule is explained.
public class SastTriageDomainTests
{
    [Theory]
    [InlineData("sastSevere")]
    [InlineData("sastLow")]
    public void Sast_offers_confirm_false_positive_wont_fix_and_reopen(string category) =>
        Assert.Equal(
            [TriageAction.Acknowledge, TriageAction.FalsePositive, TriageAction.WontFix, TriageAction.Reopen],
            TriageRules.ActionsFor(category));

    // ------------------------------------------------------------------ the gates

    private static RiskInputs Inputs(int critical = 0, int high = 0, int critDismissed = 0, int highDismissed = 0, bool ran = true) => new(
        0, 0, 0, 0, KevListedCves: 0,
        SecretsVerified: 0, SecretsUnverified: 0,
        SastCritical: critical, SastHigh: high, SastMedium: 0, SastLow: 0,
        IacCritical: 0, IacHigh: 0,
        CoverageMeasured: true, SequenceCoveragePercent: 85,
        SbomComponents: 0, SbomOutdated: 0, SbomStale: 0,
        TestsMeasured: true, TestsTotal: 1, TestsFailed: 0,
        LicenseDenied: 0, LicenseStrongCopyleft: 0, LicenseUnknown: 0,
        RanSast: ran, RanSecrets: true, RanIac: true, RanSbom: true, RanCoverage: true,
        SastCriticalDismissed: critDismissed, SastHighDismissed: highDismissed);

    private static GateResult Gate(string key, RiskInputs inputs)
    {
        var cfg = new ProjectGatesConfig();
        cfg.Gates[key] = new GateConfig { Enabled = true };
        return GateEvaluator.Evaluate(cfg, inputs, 10, null, null).Results.Single(r => r.Key == key);
    }

    [Fact]
    public void A_gate_cleared_by_dismissals_says_so()
    {
        var g = Gate(GateKeys.CriticalSast, Inputs(critDismissed: 14));
        Assert.Equal(GateVerdict.Pass, g.Verdict);
        Assert.Equal("0 critical SAST · 14 dismissed", g.Observed);

        var h = Gate(GateKeys.HighSast, Inputs(high: 2, highDismissed: 3));
        Assert.Equal(GateVerdict.Fail, h.Verdict);
        Assert.Equal("2 high SAST · 3 dismissed", h.Observed);
    }

    [Fact]
    public void Nothing_dismissed_leaves_the_observed_value_as_it_was()
    {
        Assert.Equal("0 critical SAST", Gate(GateKeys.CriticalSast, Inputs()).Observed);
        // Each gate reports its own severity's dismissals only.
        Assert.Equal("0 high SAST", Gate(GateKeys.HighSast, Inputs(critDismissed: 5)).Observed);
    }

    [Fact]
    public void An_unanswered_gate_does_not_claim_dismissals()
    {
        var g = Gate(GateKeys.CriticalSast, Inputs(critDismissed: 4, ran: false));
        Assert.Equal(GateVerdict.Unknown, g.Verdict);
        Assert.DoesNotContain("dismissed", g.Observed);
    }

    [Fact]
    public void Dismissals_never_change_the_verdict()
    {
        Assert.Equal(GateVerdict.Pass, Gate(GateKeys.CriticalSast, Inputs(critDismissed: 99)).Verdict);
        Assert.Equal(GateVerdict.Fail, Gate(GateKeys.CriticalSast, Inputs(critical: 1)).Verdict);
    }

    // ------------------------------------------------------------------ rule docs

    [Theory]
    [InlineData(ScannerKind.Roslyn, "S3358", "https://rules.sonarsource.com/csharp/RSPEC-3358")]
    [InlineData(ScannerKind.Roslyn, "CA1861", "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca1861")]
    [InlineData(ScannerKind.Roslyn, "IDE0037", "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/style-rules/ide0037")]
    [InlineData(ScannerKind.Roslyn, "RCS1077", "https://josefpihrt.github.io/docs/roslynator/analyzers/RCS1077")]
    [InlineData(ScannerKind.ReSharper, "CA2100", "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100")]
    [InlineData(ScannerKind.SonarQube, "csharpsquid:S2077", "https://rules.sonarsource.com/csharp/RSPEC-2077")]
    [InlineData(ScannerKind.SonarQube, "typescript:S1481", "https://rules.sonarsource.com/typescript/RSPEC-1481")]
    [InlineData(ScannerKind.ESLint, "no-eval", "https://eslint.org/docs/latest/rules/no-eval")]
    [InlineData(ScannerKind.ESLint, "@typescript-eslint/no-explicit-any", "https://typescript-eslint.io/rules/no-explicit-any")]
    public void Well_known_rules_link_to_their_published_page(ScannerKind scanner, string rule, string url) =>
        Assert.Equal(url, RuleReference.HelpUrl(scanner, rule));

    [Theory]
    [InlineData(ScannerKind.Roslyn, "CS8618")]          // compiler diagnostics: no stable page per id
    [InlineData(ScannerKind.Roslyn, "MYCO0001")]        // a house analyzer
    [InlineData(ScannerKind.ReSharper, "RedundantUsingDirective")]
    [InlineData(ScannerKind.SonarQube, "S2077")]        // no repository, no language
    [InlineData(ScannerKind.SonarQube, "cobol:S1")]
    [InlineData(ScannerKind.ESLint, "react/jsx-key")]
    [InlineData(ScannerKind.OpenGrep, "csharp.lang.security.sqli")]
    [InlineData(ScannerKind.Roslyn, "")]
    public void Unknown_rules_get_no_guessed_link(ScannerKind scanner, string rule) =>
        Assert.Null(RuleReference.HelpUrl(scanner, rule));
}
