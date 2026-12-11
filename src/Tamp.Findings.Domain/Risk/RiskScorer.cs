using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Domain.Risk;

// Snapshot of every aggregate input the scorer needs. Decouples the
// scorer from the API's AggregatesResponse DTO so the math stays in
// Domain and the API layer assembles inputs from its own shapes.
public sealed record RiskInputs(
    // CVE counts in the SBOM, summed across components in scope.
    int CveCritical, int CveHigh, int CveMedium, int CveLow,
    // Count of CVEs that are on the CISA Known Exploited Vulnerabilities
    // catalog. Subset of CveCritical+High+Medium+Low — independent
    // signal because KEV listing is binary "exploited in the wild,"
    // not a severity bucket. Used by the kevExposure gate.
    int KevListedCves,
    // Secret findings (TruffleHog: verified = live cred, unverified = match-only).
    int SecretsVerified, int SecretsUnverified,
    // SAST severities (Roslyn/ReSharper/OpenGrep/CodeQL, Code-Quality bucket).
    int SastCritical, int SastHigh, int SastMedium, int SastLow,
    // IaC severities (Trivy misconfig bucket).
    int IacCritical, int IacHigh,
    // Coverage. Measured=false means no report exists for any CV in scope.
    bool CoverageMeasured, double SequenceCoveragePercent,
    // SBOM staleness inputs.
    int SbomComponents, int SbomOutdated, int SbomStale,
    // Test results. Measured=false means no TestRunReport in scope.
    bool TestsMeasured, int TestsTotal, int TestsFailed,
    // License tier roll-up.
    int LicenseDenied, int LicenseStrongCopyleft, int LicenseUnknown,
    // Which scanners produced a Succeeded receipt in scope.
    bool RanSast, bool RanSecrets, bool RanIac, bool RanSbom, bool RanCoverage,
    // TFND-30 POA&M tracking: count of items in Open / InProgress status
    // whose ScheduledCompletionDate is in the past. Drives the
    // poamPastDue gate. RiskScorer ignores it — POA&M is a process
    // signal, not a score input.
    int OpenPastDuePoams = 0,
    // DAST severities — dynamic scan of a deployed target (ZAP / Nuclei).
    // Deliberately a separate bucket from SAST: a runtime-confirmed
    // exploit path is categorically stronger evidence than a static
    // pattern match against the same CWE, so the two shouldn't share a
    // saturation budget. Defaulted so existing construction sites — and
    // any policy that predates the dast categories — compile and score
    // unchanged.
    int DastCritical = 0, int DastHigh = 0, int DastMedium = 0, int DastLow = 0,
    bool RanDast = false,
    // TFND-33 … TFND-37 — design and maintainability findings: OpenAPI lint,
    // breaking-change detection, mutation testing, architecture rules.
    //
    // A SEPARATE bucket from SAST, and the separation is the point: an OpenAPI
    // style nit reported as High must never reach the criticalSast gate, or a
    // team learns to turn that gate off. No Critical bucket, because none of
    // these five tools finds something that stops a release on its own.
    int QualityHigh = 0, int QualityMedium = 0, int QualityLow = 0,
    bool RanQuality = false,
    // TFND-134 — how old the base image was when this build ran.
    //
    // Two flags rather than one, and the distinction is the whole point.
    // RanImageInspect says an image was inspected at all; BaseImageAgeDays is
    // null when it was, but the BASE image behind it could not be identified —
    // which is the common case, since the OCI annotation that names it is
    // usually absent. "We looked and the base is 400 days old" and "we looked
    // and cannot tell what the base is" are different answers, and neither is
    // "it is fine".
    int? BaseImageAgeDays = null,
    bool RanImageInspect = false,
    // TFND-27 — Section 508 / WCAG 2.1 AA.
    //
    // Split at axe's own line rather than at ours: axe grades violations
    // critical / serious / moderate / minor, and a "critical" there means a
    // control that cannot be operated at all by someone using a screen reader.
    // That is a blocker for federal acceptance, so it maps to the severe bucket
    // and is weighted accordingly.
    int A11ySevere = 0, int A11yModerate = 0, int A11yMinor = 0,
    bool RanAccessibility = false,
    // TFND-182 — the build's SBOM age in days (the snapshot's own age: now minus
    // when it was ingested), or null when no SBOM was ingested. Drives the
    // sbomAge gate; distinct from base-image age and component staleness.
    int? SbomAgeDays = null,
    // TFND-216 — a dependency vulnerability (SCA) scan produced a Succeeded receipt (OSV / Grype).
    // The CVE/KEV gates read THIS, not RanSbom: an SBOM inventory with no SCA scan is unassessed, and
    // "zero CVEs" from a scan that never ran is not a clean result. Defaulted so it's additive.
    bool RanSca = false,
    // TFND-175 code-quality process gates. QualityGateFailed>0 blocks the qualityGate gate;
    // HasQualityGateVerdict is the "did a gate verdict get reported" ran-flag (no verdict = Unknown).
    int QualityGateFailed = 0,
    bool HasQualityGateVerdict = false,
    // UnanalyzedLanguages>0 blocks the analysisCoverage gate; HasAnalysisCoverage is its ran-flag.
    int UnanalyzedLanguages = 0,
    bool HasAnalysisCoverage = false,
    // Components in the build's SBOM that match the banned / known-malicious list (CM-8(3), TFND-211).
    int UnauthorizedComponents = 0,
    // Producer-reported posture, keyed by PostureCheck.Id (TFND-212). Null/absent = never reported.
    IReadOnlyDictionary<string, PostureReading>? Posture = null,
    // TFND-213 / RA-5(4) discoverable information. Classified from findings we already
    // ingest (see ExposureClasses): Disclosure-tier items block, Fingerprint-tier ones are
    // counted and reported. RanExposureAnalysis is the ran-flag — a secret scan OR a
    // dynamic scan produced a receipt. Zero from neither is nobody having looked.
    //
    // The scorer ignores all three: an exposure is already scored under its own category
    // (a verified secret in secrets, a ZAP alert in dast). Counting it twice would move a
    // number without any new evidence behind it. This is a gate input.
    int DisclosureExposures = 0,
    int FingerprintExposures = 0,
    bool RanExposureAnalysis = false,
    // Per-class counts keyed by ExposureClass.Id, so the gate's verdict can say WHAT is
    // discoverable rather than how much. Null when nothing was classified.
    IReadOnlyDictionary<string, int>? ExposuresByClass = null,
    // TFND-275: the components that are licence OBLIGATIONS — the denominator the
    // unknown-licence percentage is taken over. First-party projects and CI actions
    // are in SbomComponents (staleness still applies) but are not obligations.
    // Null = not computed (older construction sites): fall back to SbomComponents.
    int? LicenseComponents = null,
    // TFND-278: secret findings a person BLOCKED. Project-wide, not per-build: a block holds
    // the verifiedSecrets gate at Fail on every build until someone attests rotation, even
    // when the finding is unverified or has vanished from the scan. The scorer ignores it —
    // a block is a release decision, not new evidence.
    IReadOnlyList<FindingBlock>? SecretBlocks = null,
    // TFND-277: severe SAST findings a person (or a suppression) DISMISSED on this build.
    // Not counted — that is what dismissing means — but the criticalSast / highSast gates
    // report them next to their observed value, so a cleared gate cannot hide a pile of
    // dismissals. The scorer ignores both.
    int SastCriticalDismissed = 0,
    int SastHighDismissed = 0,
    // TFND-293: the LATEST tamp build run of each build in scope that has one (one entry per
    // build, by start time, falling back to upload time). Null or empty = no run was posted,
    // which the buildRunSucceeded gate reads as Unknown. The scorer ignores it — whether the
    // build finished is a release decision, not a risk magnitude.
    IReadOnlyList<BuildRunOutcome>? BuildRuns = null,
    // TFND-310: whether the advisory feeds the kevExposure and unauthorizedComponent gates match
    // against are CURRENT on this instance. A feed that is turned off, has never synced (or been
    // imported), or is older than its configured limit leaves "0 matches" meaning nothing was
    // checked, so those gates read Unknown rather than Pass. A match is still a Fail either way.
    //
    // Null means the caller did not say, and is treated as current: RiskInputs is a pure value
    // built in many places (tests, the component gallery), and the one production builder
    // (RiskInputsBuilder) always supplies both — an integration test holds it to that.
    // The scorer ignores both.
    FeedReading? KevFeed = null,
    FeedReading? MaliciousPackageFeed = null,
    // TFND-321: how many of SbomOutdated / SbomStale are DEV dependencies — the subset whose
    // SbomComponent.DevDependency the SBOM producer set (test, build or analyzer only). They are
    // SUBSETS: SbomOutdated and SbomStale stay the whole counts, so every reader that reports "N
    // outdated" is unchanged. The sbomStaleness sub-score weighs these by the category's devFactor
    // (see RiskScorer.SbomStaleness). Defaulted to zero, which scores everything as runtime — the
    // behaviour before this field existed — so a construction site that does not know the split
    // (tests, the component gallery) scores exactly as it did.
    int SbomOutdatedDev = 0,
    int SbomStaleDev = 0);

/// <summary>
/// The state of one advisory feed as a gate needs it (TFND-310). <paramref name="Reason"/> is a short,
/// host-free phrase ("the KEV feed has never synced or been imported") — it is rendered into gate
/// verdicts, which the public report shows verbatim, so it must never carry a mirror URL.
/// </summary>
public sealed record FeedReading(bool Current, string Reason)
{
    public static readonly FeedReading Ok = new(true, "current");
}

/// <summary>
/// The outcome of one build's latest tamp build run (TFND-293), as the buildRunSucceeded gate
/// needs it. <paramref name="Status"/> is tamp's own word (succeeded | failed | cancelled |
/// incomplete) and is not trusted to be one of them: anything other than succeeded is not a
/// success. <paramref name="Flavor"/> names which build of the commit this was, when it has one.
/// </summary>
public sealed record BuildRunOutcome(string Status, string? FirstFailedTarget, string? Flavor = null);

/// <summary>
/// A person's block on one finding (TFND-278), carried into gate evaluation so the
/// verdict can name who blocked what and why.
/// </summary>
public sealed record FindingBlock(
    string RuleId, string? FilePath, string BlockedBy, string Reason, DateTimeOffset BlockedAt);

/// <summary>The latest producer-reported state of one posture check.</summary>
public sealed record PostureReading(Values.PostureStatus Status, string? Detail, DateTimeOffset ObservedAt);

public sealed record RiskCategoryBreakdown(
    string Key,
    bool Enabled,
    // The weight exactly as authored in the policy. Under SchemaVersion 1
    // this is absolute points out of 100; under 2 it's a relative weight
    // whose scale is arbitrary (10/20/30 scores the same as 1/2/3).
    double Max,
    // Points this category can actually cost at full saturation, after
    // normalisation: 100 * Max / WeightBasis. For a well-formed v1 policy
    // (everything enabled, weights summing to 100) this equals Max. This
    // is the number worth showing an admin — it stays truthful when they
    // author weights that don't sum to anything in particular.
    double EffectiveMax,
    double SubScore,
    double Contribution,
    // True when the raw sub-score reached or passed its ceiling and was
    // clamped — more findings of this class cannot raise the score.
    //
    // Today this is exactly equivalent to SubScore == 1.0, so it is
    // strictly redundant. It exists anyway for two reasons:
    //
    //  - Re-deriving it means a caller writing `SubScore >= 1`, which is a
    //    floating-point equality test in disguise, performed far away from
    //    the arithmetic that produced the value. Here it is decided next to
    //    the clamp that creates it.
    //  - The redesign's project hub renders this fact twice on the same row
    //    — the SAT chip and the red bar fill — and the hand-off is explicit
    //    that RiskScorer should expose the breakdown per category rather
    //    than have the UI recompute it. Two independent derivations of one
    //    fact are exactly how the "9 gates enabled" contradiction happened
    //    (TFND-78).
    bool Saturated);

public sealed record RiskResult(
    double Score,           // 0..100
    string Band,            // "green" | "yellow" | "orange" | "red"
    int SchemaVersion,
    // Sum of Max across ENABLED categories. 100 for a well-formed v1
    // policy. Zero when every category is disabled — the caller should
    // treat that as "unscored" rather than "scored zero".
    double WeightBasis,
    IReadOnlyList<RiskCategoryBreakdown> Breakdown);

public static class RiskScorer
{
    // SchemaVersion 1 — fixed 100-point budget. Category.Max is absolute
    //   points; the weights are expected to sum to 100 and nothing enforces
    //   it. Disabling a category shrinks the numerator but not the implicit
    //   denominator, so turning a check OFF makes a project score BETTER.
    //
    // SchemaVersion 2 — normalised. Category.Max is a relative weight and
    //   the denominator is derived from whichever categories are enabled.
    //   Disabling a category redistributes its share across the rest
    //   instead of deflating the score, and adding a new category (dast)
    //   no longer requires stealing points from existing ones.
    //
    // The two agree exactly for a well-formed v1 policy: when every
    // category is enabled and the weights sum to 100, 100 * S / 100 == S.
    // Divergence is confined to configs that were already miscalibrated.
    public const int MaxSupportedSchemaVersion = 2;

    /// <summary>
    /// What each category's ceiling actually is under this policy, with no
    /// findings involved.
    ///
    /// The policy editor needs this to show effective maxima that move as
    /// weights change and categories are toggled — which is the whole point of
    /// that screen: A CATEGORY'S CEILING IS NOT A FIXED NUMBER. Extracted here
    /// rather than reimplemented in the editor, because a second implementation
    /// would eventually disagree with the scorer and the editor would then be
    /// demonstrating a normalisation that does not happen.
    /// </summary>
    public static IReadOnlyDictionary<string, double> EffectiveMaxima(RiskPolicyConfig policy)
    {
        var basis = WeightBasis(policy);
        var denominator = policy.SchemaVersion >= 2 ? basis : 100.0;

        var maxima = new Dictionary<string, double>(policy.Categories.Count);
        foreach (var (key, cat) in policy.Categories)
        {
            maxima[key] = !cat.Enabled || cat.Max <= 0 || denominator <= 0
                ? 0
                : 100.0 * cat.Max / denominator;
        }
        return maxima;
    }

    /// <summary>
    /// Sum of Max across ENABLED categories. This is what makes disabling a
    /// category redistribute its share rather than deflate the whole score.
    /// </summary>
    public static double WeightBasis(RiskPolicyConfig policy)
    {
        var basis = 0.0;
        foreach (var (_, cat) in policy.Categories)
        {
            if (cat.Enabled && cat.Max > 0) basis += cat.Max;
        }
        return basis;
    }

    public static RiskResult Compute(RiskPolicyConfig policy, RiskInputs i)
    {
        if (policy.SchemaVersion is < 1 or > MaxSupportedSchemaVersion)
            throw new InvalidOperationException(
                $"RiskScorer understands SchemaVersion 1..{MaxSupportedSchemaVersion} (got {policy.SchemaVersion}).");

        // Weight basis over enabled categories only — this is what makes
        // disabling a category redistribute rather than deflate.
        var basis = WeightBasis(policy);

        // The entire behavioural difference between the two schema
        // versions is this denominator.
        var denominator = policy.SchemaVersion >= 2 ? basis : 100.0;

        var rows = new List<RiskCategoryBreakdown>(policy.Categories.Count);
        var total = 0.0;

        foreach (var (key, cat) in policy.Categories)
        {
            if (!cat.Enabled || cat.Max <= 0)
            {
                // Disabled rows still render so the policy editor can show
                // the full category set with its zeroed contribution.
                rows.Add(new RiskCategoryBreakdown(key, false, cat.Max, 0, 0, 0, false));
                continue;
            }

            var effectiveMax = denominator <= 0 ? 0 : 100.0 * cat.Max / denominator;
            var raw = ComputeSubScore(key, cat.Weights, i);
            // At exactly 1.0 the category is already at its ceiling, so more
            // findings of that class cannot cost anything further. That is
            // saturation, not "one more away from it".
            var saturated = raw >= 1.0;
            var sub = Math.Clamp(raw, 0, 1);
            var contribution = sub * effectiveMax;

            rows.Add(new RiskCategoryBreakdown(key, true, cat.Max, effectiveMax, sub, contribution, saturated));
            total += contribution;
        }

        // v2 cannot exceed 100 by construction. The clamp stays because it
        // still does real work for a v1 policy whose weights sum past 100.
        total = Math.Clamp(total, 0, 100);
        return new RiskResult(total, BandFor(total, policy.Bands), policy.SchemaVersion, basis, rows);
    }

    private static double ComputeSubScore(string key, Dictionary<string, double> w, RiskInputs i)
    {
        double Get(string k, double def = 0) => w.TryGetValue(k, out var v) ? v : def;

        switch (key)
        {
            case RiskCategoryNames.Cve:
                return i.CveCritical * Get("critical")
                     + i.CveHigh     * Get("high")
                     + i.CveMedium   * Get("medium")
                     + i.CveLow      * Get("low");

            case RiskCategoryNames.Secrets:
                return i.SecretsVerified   * Get("verified")
                     + i.SecretsUnverified * Get("unverified");

            case RiskCategoryNames.SastSevere:
                return i.SastCritical * Get("critical")
                     + i.SastHigh     * Get("high");

            case RiskCategoryNames.DastSevere:
                return i.DastCritical * Get("critical")
                     + i.DastHigh     * Get("high");

            case RiskCategoryNames.Quality:
                // Severity-weighted like the other finding categories, but with
                // its own weights so an architecture violation and a critical
                // CVE are not implicitly equated. Saturates at "count × weight
                // reaches 1", the same shape as sastSevere.
                return i.QualityHigh   * Get("high")
                     + i.QualityMedium * Get("medium")
                     + i.QualityLow    * Get("low");

            case RiskCategoryNames.Accessibility:
                return i.A11ySevere   * Get("severe")
                     + i.A11yModerate * Get("moderate")
                     + i.A11yMinor    * Get("minor");

            case RiskCategoryNames.IacSevere:
                return i.IacCritical * Get("critical")
                     + i.IacHigh     * Get("high");

            case RiskCategoryNames.Coverage:
            {
                if (!i.CoverageMeasured) return Get("unmeasuredScore", 1.0);
                var target = Get("targetPercent", 80);
                if (target <= 0) return 0;
                return Math.Max(0, (target - i.SequenceCoveragePercent) / target);
            }

            case RiskCategoryNames.SbomStaleness:
                return SbomStaleness(w, i).RawSubScore;

            case RiskCategoryNames.BaseImageAge:
            {
                // Unknown scores ZERO here, deliberately — the gate is where
                // "nobody looked" becomes visible, not the score. A score that
                // penalised an unmeasured base image would make every project
                // without container builds look worse than it is, and the
                // majority of projects on an instance have no image at all.
                if (i.BaseImageAgeDays is not { } age) return 0;

                // A SATURATION FRACTION in 0..1, like every other category
                // here — the category's Max carries the weight, not this.
                // Returning points instead would clamp at 1.0 and make every
                // base image past a few months score identically, which is
                // exactly the bug the ramp exists to avoid.
                var grace = Get("graceDays", 90);
                var ceiling = Get("ceilingDays", 365);

                if (age <= grace) return 0;

                // A ceiling at or below the grace period is a malformed policy.
                // Treating it as fully saturated is the safe reading: the
                // author asked for anything past grace to be as bad as it gets.
                if (ceiling <= grace) return 1;

                // Linear from grace to ceiling, then flat. Past the ceiling the
                // answer is already "replace this", and letting it keep
                // climbing would let one ancient base image swamp every other
                // category in the score.
                return Math.Min(1.0, (age - grace) / (ceiling - grace));
            }

            case RiskCategoryNames.Tests:
            {
                if (!i.TestsMeasured) return Get("unmeasuredScore", 0.5);
                if (i.TestsFailed == 0) return 0;
                if (i.TestsTotal == 0) return Get("anyFailureFloor", 0.1);
                var rate = (double)i.TestsFailed / i.TestsTotal;
                return rate * Get("failureMultiplier") + Get("anyFailureFloor");
            }

            case RiskCategoryNames.License:
            {
                var totalKnown = Math.Max(1, i.LicenseComponents ?? i.SbomComponents); // avoid div-by-zero
                var unknownPct = (double)i.LicenseUnknown / totalKnown;
                return i.LicenseDenied         * Get("denied")
                     + i.LicenseStrongCopyleft * Get("strongCopyleft")
                     + unknownPct              * Get("unknownPctMul");
            }

            case RiskCategoryNames.SastLow:
                return i.SastMedium * Get("medium")
                     + i.SastLow    * Get("low");

            case RiskCategoryNames.DastLow:
                return i.DastMedium * Get("medium")
                     + i.DastLow    * Get("low");

            case RiskCategoryNames.MissingScanners:
                return MissingScannersSubScore(w, i);

            default:
                // Unknown category in the policy — skip silently. Lets new
                // categories ship in the seed without breaking existing
                // deployments mid-upgrade.
                return 0;
        }
    }

    // Which scanner classes we expect to see for this project, and how
    // heavily each absence counts.
    //
    // v1 hardcoded five classes with equal weight, which permanently dinged
    // projects that legitimately have no such surface — a pure library has
    // no Terraform to scan, and nothing without a deployed endpoint can run
    // DAST. v2 reads the expected set from Weights: a weight > 0 means "we
    // expect this class here", 0 or absent means "not applicable".
    //
    // An empty/unconfigured bag falls back to the original five (DAST
    // excluded) so every policy authored before this change scores
    // identically.
    private static double MissingScannersSubScore(Dictionary<string, double> w, RiskInputs i)
    {
        double expected = 0, missing = 0;
        foreach (var e in MissingScannerExpectations(w, i))
        {
            if (e.Weight <= 0) continue;
            expected += e.Weight;
            if (!e.Ran) missing += e.Weight;
        }

        return expected <= 0 ? 0 : missing / expected;
    }

    /// <summary>
    /// The scanner classes the missingScanners category weighs, each with the weight this policy
    /// gives it and whether the build ran it (TFND-317). A weight of zero means the class is not
    /// expected here and costs nothing either way.
    ///
    /// Public so the agent surface can list what is missing from the SAME derivation the sub-score
    /// uses — the legacy fallback included — rather than re-deciding which classes count.
    /// </summary>
    public static IReadOnlyList<ScannerExpectation> MissingScannerExpectations(
        IReadOnlyDictionary<string, double> w, RiskInputs i)
    {
        ReadOnlySpan<(string Key, bool Ran)> expectations =
        [
            (ExpectedScannerKeys.Sast,     i.RanSast),
            (ExpectedScannerKeys.Secrets,  i.RanSecrets),
            (ExpectedScannerKeys.Iac,      i.RanIac),
            (ExpectedScannerKeys.Sbom,     i.RanSbom),
            (ExpectedScannerKeys.Coverage, i.RanCoverage),
            (ExpectedScannerKeys.Dast,     i.RanDast),
            (ExpectedScannerKeys.Accessibility, i.RanAccessibility),
        ];

        double Weight(string k) => w.TryGetValue(k, out var v) ? v : 0;

        var configured = false;
        foreach (var (key, _) in expectations)
        {
            if (Weight(key) > 0) { configured = true; break; }
        }

        var rows = new List<ScannerExpectation>(expectations.Length);
        foreach (var (key, ran) in expectations)
        {
            // The legacy fallback reproduces the v1 five-class denominator
            // exactly: every class weighted 1 except dast and accessibility,
            // which v1 had no concept of. Adding either to the fallback would
            // retroactively penalise every project on a pre-existing policy for
            // not running a scanner nobody had asked them to run.
            var weight = configured
                ? Weight(key)
                : (key is ExpectedScannerKeys.Dast or ExpectedScannerKeys.Accessibility ? 0 : 1);

            rows.Add(new ScannerExpectation(key, weight, ran));
        }

        return rows;
    }

    /// <summary>The sbomStaleness weight key for what a dev dependency counts as (TFND-321).</summary>
    public const string DevFactorKey = "devFactor";

    /// <summary>
    /// What an outdated or stale dev dependency counts as, against 1 for a runtime one, when the
    /// policy's sbomStaleness category has no <see cref="DevFactorKey"/> (TFND-321). Scott's
    /// decision: dev and test dependencies are not deployed and have no long-running status.
    /// </summary>
    public const double DefaultDevFactor = 0.25;

    /// <summary>
    /// Every term of the sbomStaleness sub-score, from the policy's weights for that category and
    /// the scorer's inputs (TFND-321). Public so the category page and get_score_category show the
    /// working from the SAME derivation the scorer uses — a surface that re-derived it would give
    /// a second answer to one question the moment either changed.
    ///
    /// The dev weighting is on the NUMERATOR only: a dev component that is outdated counts
    /// <c>devFactor</c> of a runtime one, and the denominator stays every component in the SBOM.
    /// Weighting both would score an all-dev project exactly as before, which defeats the point.
    /// A policy without the key gets <see cref="DefaultDevFactor"/>; stored policies are not edited.
    /// </summary>
    public static SbomStalenessTerms SbomStaleness(IReadOnlyDictionary<string, double> w, RiskInputs i)
    {
        double Get(string k, double def) => w.TryGetValue(k, out var v) ? v : def;

        // The dev counts are subsets of the totals. Clamped so a malformed construction cannot make
        // the runtime count negative (or count a dev component that is not in the total at all).
        var outdatedDev = Math.Clamp(i.SbomOutdatedDev, 0, Math.Max(0, i.SbomOutdated));
        var staleDev = Math.Clamp(i.SbomStaleDev, 0, Math.Max(0, i.SbomStale));

        return new SbomStalenessTerms(
            Components: i.SbomComponents,
            OutdatedRuntime: i.SbomOutdated - outdatedDev, OutdatedDev: outdatedDev,
            StaleRuntime: i.SbomStale - staleDev, StaleDev: staleDev,
            OutdatedWeight: Get("outdated", 0),
            StaleWeight: Get("stale", 0),
            // A negative factor would make an outdated dev dependency IMPROVE the score. Floored at
            // zero ("dev dependencies do not count"), the furthest a policy can sensibly go.
            DevFactor: Math.Max(0, Get(DevFactorKey, DefaultDevFactor)),
            DevFactorDefaulted: !w.ContainsKey(DevFactorKey));
    }

    // The overall risk score is just another banded metric — classify it through the shared
    // BandScale so the score, coverage, tests and the badge all agree on what green means.
    private static string BandFor(double score, RiskBands b) =>
        BandScale.RiskScore(b).SlugFor(score);
}

/// <summary>
/// One scanner class the missingScanners category weighs (TFND-317): its weight under this
/// policy (zero or less = not expected, costs nothing) and whether the build ran it.
/// </summary>
public sealed record ScannerExpectation(string Key, double Weight, bool Ran);

/// <summary>
/// The sbomStaleness sub-score with its working shown (TFND-321): runtime and dev counts, the
/// policy's weights, and the dev factor applied. <see cref="RawSubScore"/> is what the scorer
/// clamps into the category's 0..1 sub-score.
///
///   weightedOutdated = outdatedRuntime + devFactor × outdatedDev   (stale the same way)
///   raw = weightedOutdated / components × outdated + weightedStale / components × stale
/// </summary>
public sealed record SbomStalenessTerms(
    int Components,
    int OutdatedRuntime, int OutdatedDev,
    int StaleRuntime, int StaleDev,
    double OutdatedWeight, double StaleWeight, double DevFactor,
    // True when the policy has no devFactor key and the default applied — said on the page and
    // to agents, so "0.25" is not mistaken for something an admin chose.
    bool DevFactorDefaulted = false)
{
    public int Outdated => OutdatedRuntime + OutdatedDev;
    public int Stale => StaleRuntime + StaleDev;

    // With no dev components these are the integer counts exactly, so an all-runtime build
    // scores bit-for-bit what it did before the dev factor existed.
    public double WeightedOutdated => OutdatedRuntime + DevFactor * OutdatedDev;
    public double WeightedStale => StaleRuntime + DevFactor * StaleDev;

    public double RawSubScore => Components == 0
        ? 0
        : WeightedOutdated / Components * OutdatedWeight
        + WeightedStale / Components * StaleWeight;
}

// Weight keys understood by the missingScanners category. Each names a
// class of scanner rather than a specific tool, so swapping Trivy for
// Checkov doesn't change the policy.
public static class ExpectedScannerKeys
{
    public const string Sast = "sast";
    public const string Secrets = "secrets";
    public const string Iac = "iac";
    public const string Sbom = "sbom";
    public const string Coverage = "coverage";
    public const string Dast = "dast";
    // TFND-27. Absent from the legacy fallback below, so no policy authored
    // before accessibility existed suddenly starts penalising a project for not
    // running a scanner it has never heard of.
    public const string Accessibility = "accessibility";
}
