using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Tests;

// TFND-293: the optional buildRunSucceeded gate. A failed or incomplete build must not be able to
// back a release attestation — but the gate is OFF in everything we ship, so turning it into a
// blocker is a project's choice and nothing that is clear today becomes blocked by its arrival.
public class BuildRunGateTests
{
    private static RiskInputs Clean() => new(
        0, 0, 0, 0, KevListedCves: 0, SecretsVerified: 0, SecretsUnverified: 0,
        SastCritical: 0, SastHigh: 0, SastMedium: 0, SastLow: 0, IacCritical: 0, IacHigh: 0,
        CoverageMeasured: true, SequenceCoveragePercent: 85, SbomComponents: 10, SbomOutdated: 0, SbomStale: 0,
        TestsMeasured: true, TestsTotal: 100, TestsFailed: 0,
        LicenseDenied: 0, LicenseStrongCopyleft: 0, LicenseUnknown: 0,
        RanSast: true, RanSecrets: true, RanIac: true, RanSbom: true, RanCoverage: true, RanSca: true, RanDast: true)
    {
        RanImageInspect = true, BaseImageAgeDays = 10, SbomAgeDays = 3,
        HasQualityGateVerdict = true, HasAnalysisCoverage = true, RanExposureAnalysis = true,
    };

    private static ProjectGatesConfig On()
    {
        var cfg = new ProjectGatesConfig();
        cfg.Gates[GateKeys.BuildRunSucceeded] = new GateConfig { Enabled = true };
        return cfg;
    }

    private static GateResult Eval(params BuildRunOutcome[] runs) => Eval(On(), Clean() with { BuildRuns = runs });

    private static GateResult Eval(ProjectGatesConfig cfg, RiskInputs inputs) =>
        GateEvaluator.Evaluate(cfg, inputs, 5, null, null).Results.Single(r => r.Key == GateKeys.BuildRunSucceeded);

    // ---------------------------------------------------------------- verdicts

    [Fact]
    public void A_succeeded_run_passes()
    {
        var r = Eval(new BuildRunOutcome("succeeded", null));
        Assert.Equal(GateVerdict.Pass, r.Verdict);
        Assert.Equal("succeeded", r.Observed);
        Assert.False(r.Blocks);
        Assert.Null(r.Threshold);
    }

    [Fact]
    public void Status_matching_ignores_case_and_padding()
    {
        Assert.Equal(GateVerdict.Pass, Eval(new BuildRunOutcome(" Succeeded ", null)).Verdict);
    }

    [Fact]
    public void A_failed_run_fails_naming_the_first_failed_target()
    {
        var r = Eval(new BuildRunOutcome("failed", "Compile"));
        Assert.Equal(GateVerdict.Fail, r.Verdict);
        Assert.Equal("failed at Compile", r.Observed);
        Assert.True(r.Blocks);
        Assert.Contains("failed at Compile", r.Reason);
    }

    [Theory]
    [InlineData("cancelled", "Test", "cancelled at Test")]
    [InlineData("canceled", null, "cancelled")]
    [InlineData("incomplete", null, "incomplete")]
    [InlineData("incomplete", "Publish", "incomplete at Publish")]
    [InlineData("failed", null, "failed")]
    public void Cancelled_and_incomplete_runs_fail_with_their_status(string status, string? target, string observed)
    {
        var r = Eval(new BuildRunOutcome(status, target));
        Assert.Equal(GateVerdict.Fail, r.Verdict);
        Assert.Equal(observed, r.Observed);
    }

    [Theory]
    [InlineData("")]
    [InlineData("passed")]
    [InlineData("success")]
    public void A_status_that_is_not_succeeded_is_never_read_as_success(string status)
    {
        var r = Eval(new BuildRunOutcome(status, null));
        Assert.Equal(GateVerdict.Fail, r.Verdict);
        Assert.Equal("unrecognised status", r.Observed);
    }

    [Fact]
    public void No_run_posted_is_unknown_not_pass()
    {
        var none = Eval(On(), Clean());
        Assert.Equal(GateVerdict.Unknown, none.Verdict);
        Assert.Equal("no build-run posted", none.Observed);
        Assert.True(none.Blocks);
        Assert.Contains("no tamp build run was posted", none.Reason);

        Assert.Equal(GateVerdict.Unknown, Eval(On(), Clean() with { BuildRuns = [] }).Verdict);
    }

    // The public report renders Observed verbatim (TFND-215), so producer text that is not a target
    // name does not reach it.
    [Theory]
    [InlineData("https://ci.internal.example/job/42")]
    [InlineData("build.corp.local")]
    [InlineData("Compile Release")]
    public void A_target_that_is_not_a_target_name_is_left_out_of_observed(string target)
    {
        var r = Eval(new BuildRunOutcome("failed", target));
        Assert.Equal(GateVerdict.Fail, r.Verdict);
        Assert.Equal("failed", r.Observed);
    }

    [Fact]
    public void An_overlong_target_name_is_left_out_but_a_64_character_one_is_kept()
    {
        Assert.Equal("failed", Eval(new BuildRunOutcome("failed", new string('A', 65))).Observed);
        Assert.Equal("failed at " + new string('A', 64), Eval(new BuildRunOutcome("failed", new string('A', 64))).Observed);
        Assert.Equal("failed at Pack-Nuget_2", Eval(new BuildRunOutcome("failed", "Pack-Nuget_2")).Observed);
    }

    // ---------------------------------------------------------------- several builds of one commit

    [Fact]
    public void Every_build_of_the_commit_must_have_succeeded()
    {
        var all = Eval(new BuildRunOutcome("succeeded", null, "net10"), new BuildRunOutcome("succeeded", null, "web"));
        Assert.Equal(GateVerdict.Pass, all.Verdict);
        Assert.Equal("succeeded (2 builds)", all.Observed);
        Assert.Contains("each of the 2 builds", all.Reason);

        // One flavor's failure is not hidden by another flavor's success.
        var one = Eval(new BuildRunOutcome("succeeded", null, "web"), new BuildRunOutcome("failed", "Compile", "net10"));
        Assert.Equal(GateVerdict.Fail, one.Verdict);
        Assert.Equal("failed at Compile", one.Observed);
        Assert.Contains("net10: failed at Compile", one.Reason);
    }

    [Fact]
    public void Several_failing_builds_are_counted_and_named()
    {
        var r = Eval(
            new BuildRunOutcome("incomplete", null, "web"),
            new BuildRunOutcome("failed", "Test", "net10"),
            new BuildRunOutcome("succeeded", null, "docs"));
        Assert.Equal(GateVerdict.Fail, r.Verdict);
        Assert.Equal("failed at Test (+1 more)", r.Observed);   // ordered by flavor: net10 before web
        Assert.Contains("net10: failed at Test; web: incomplete", r.Reason);
    }

    // ---------------------------------------------------------------- off by default

    [Fact]
    public void Switched_off_the_gate_never_blocks_whatever_the_run_says()
    {
        foreach (var inputs in new[] { Clean(), Clean() with { BuildRuns = [new BuildRunOutcome("failed", "Compile")] } })
        {
            var r = Eval(new ProjectGatesConfig(), inputs);
            Assert.False(r.Enabled);
            Assert.False(r.Blocks);
        }
    }

    [Fact]
    public void The_gate_is_catalogued_labelled_described_and_boolean()
    {
        Assert.Contains(GateKeys.BuildRunSucceeded, GateEvaluator.WellKnownGateKeys);
        Assert.Equal("Build run succeeded", GateEvaluator.Label(GateKeys.BuildRunSucceeded));
        Assert.Contains("Off in every shipped template", GateEvaluator.Describe(GateKeys.BuildRunSucceeded));
        Assert.Null(GateEvaluator.RequiredCapability(GateKeys.BuildRunSucceeded));
    }

    public static IEnumerable<object[]> ShippedTemplates() =>
    [
        [PolicyTemplateDefaults.TampStandardName, PolicyTemplateDefaults.BuildTampStandard()],
        [PolicyTemplateDefaults.FedRampLowName, PolicyTemplateDefaults.BuildFedRampLow()],
        [PolicyTemplateDefaults.FedRampModerateName, PolicyTemplateDefaults.BuildFedRampModerate()],
        [PolicyTemplateDefaults.FedRampHighName, PolicyTemplateDefaults.BuildFedRampHigh()],
        [PolicyTemplateDefaults.GovRampCoreName, PolicyTemplateDefaults.BuildGovRampCore()],
        [PolicyTemplateDefaults.TampModuleLibraryName, PolicyTemplateDefaults.BuildTampModuleLibrary()],
        [PolicyTemplateDefaults.TampModuleContainerName, PolicyTemplateDefaults.BuildTampModuleContainer()],
        [PolicyTemplateDefaults.TampModuleServiceName, PolicyTemplateDefaults.BuildTampModuleService()],
    ];

    [Theory]
    [MemberData(nameof(ShippedTemplates))]
    public void Every_shipped_template_leaves_the_gate_off(string name, PolicyLayer template)
    {
        Assert.False(template.Gates.TryGetValue(GateKeys.BuildRunSucceeded, out var g) && g.Enabled, name);
        // Nor does the template claim a control on the strength of it.
        Assert.DoesNotContain(template.Assertions, a => a.Gates.Contains(GateKeys.BuildRunSucceeded));
    }

    [Fact]
    public void Every_archetype_layer_and_the_project_default_leave_the_gate_off()
    {
        foreach (var archetype in new ProjectArchetype?[] { null, ProjectArchetype.Library, ProjectArchetype.ContainerAction, ProjectArchetype.ServiceApp })
            Assert.False(ArchetypeLayers.For(archetype).Gates.TryGetValue(GateKeys.BuildRunSucceeded, out var g) && g.Enabled);
        Assert.False(ProjectGatesDefaults.Empty().Gates.ContainsKey(GateKeys.BuildRunSucceeded));
    }

    // The proof that nothing clear today becomes blocked: under every shipped template composed with
    // every archetype layer (the stack a project actually resolves), the ship decision is the same
    // whether the build has no run, a failed run, or an incomplete one.
    [Theory]
    [MemberData(nameof(ShippedTemplates))]
    public void No_shipped_policy_stack_changes_its_ship_decision_because_of_a_build_run(string name, PolicyLayer template)
    {
        var archetypes = new ProjectArchetype?[] { null, ProjectArchetype.Library, ProjectArchetype.ContainerAction, ProjectArchetype.ServiceApp };
        foreach (var archetype in archetypes)
        {
            var merged = PolicyLayerMerge.Resolve([(template, name), (ArchetypeLayers.For(archetype), ArchetypeLayers.Label(archetype))]);
            var cfg = new ProjectGatesConfig();
            foreach (var (key, g) in merged.Gates)
                if (g.Enabled) cfg.Gates[key] = new GateConfig { Enabled = true, Threshold = g.Threshold };

            var baseline = GateEvaluator.Evaluate(cfg, Clean(), 5, null, null);
            foreach (var runs in new IReadOnlyList<BuildRunOutcome>?[]
                     {
                         null,
                         [new BuildRunOutcome("failed", "Compile")],
                         [new BuildRunOutcome("incomplete", null)],
                         [new BuildRunOutcome("cancelled", null)],
                     })
            {
                var withRuns = GateEvaluator.Evaluate(cfg, Clean() with { BuildRuns = runs }, 5, null, null);
                Assert.Equal(baseline.ClearToShip, withRuns.ClearToShip);
                Assert.Equal(baseline.Blocking, withRuns.Blocking);
                Assert.False(withRuns.Results.Single(r => r.Key == GateKeys.BuildRunSucceeded).Enabled, $"{name} / {archetype}");
            }
        }
    }
}
