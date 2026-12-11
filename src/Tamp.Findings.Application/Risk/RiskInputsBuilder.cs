using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Feeds;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Risk;

// Builds RiskInputs for an explicit set of ComponentVersions. The
// /aggregates endpoint computes the same shape inline against the
// project's "latest canonical" CV set; this service is for the
// per-build evaluator path where we need to score a specific commit's
// CV set OR an arbitrary prior CV set.
public sealed class RiskInputsBuilder(FindingsDbContext db, VexResolver vexResolver, Licensing.LicenseResolutionService licenses,
    Feeds.FeedStatusService feeds)
{
    // TFND-310: whether the KEV and malicious-package feeds are current. Read once per builder (a hub
    // render builds inputs for every build in its history) — the feeds do not move inside a request.
    private FeedReadings? _feeds;

    // Canonical groupings live in Domain — the same sets decide which hash a
    // finding gets at ingest and which browse surface renders it, and those
    // three must not drift apart.
    private static readonly IReadOnlySet<ScannerKind> SastSet = ScannerKinds.Sast;
    private static readonly IReadOnlySet<ScannerKind> DastSet = ScannerKinds.Dast;

    public Task<RiskInputs> BuildAsync(IReadOnlyList<Guid> cvIds, RiskPolicyConfig policy, CancellationToken ct)
        => BuildAsync(cvIds, policy, projectId: null, ct);

    // projectId is optional — the per-build evaluator passes it so VEX
    // statements scoped to the project filter the CVE counts. The
    // /aggregates path (which has its own VEX integration) doesn't
    // need to use this overload yet but it's available.
    private static readonly IReadOnlySet<ScannerKind> QualitySet = ScannerKinds.Quality;
    private static readonly IReadOnlySet<ScannerKind> A11ySet = ScannerKinds.Accessibility;
    private static readonly IReadOnlySet<ScannerKind> ScaSet = ScannerKinds.Sca;

    public async Task<RiskInputs> BuildAsync(IReadOnlyList<Guid> cvIds, RiskPolicyConfig policy, Guid? projectId, CancellationToken ct)
    {
        if (cvIds.Count == 0) return Empty();

        // Open findings grouped by scanner + severity + sub-category.
        // SubCategory disambiguates Trivy's misconfig vs secret rows.
        var dupeIds = (await FindingDedupe.DuplicateIdsAsync(db, cvIds, ct)).ToArray();
        var rawFindings = await db.Findings.AsNoTracking()
            .Where(f => cvIds.Contains(f.ComponentVersionId) && f.Status == FindingStatus.Open && !dupeIds.Contains(f.Id))
            .GroupBy(f => new { f.Scanner, f.Severity, f.SubCategory })
            .Select(g => new { g.Key.Scanner, g.Key.Severity, g.Key.SubCategory, Count = g.Count() })
            .ToListAsync(ct);

        // Apply per-scanner severity ceiling from the policy BEFORE
        // bucketing — preserves SubCategory so Trivy stays split across
        // IaC vs secret. Default (no overrides) leaves data unchanged.
        var findings = rawFindings
            .Select(x => new
            {
                x.Scanner,
                Severity = CapSeverity(x.Scanner, x.Severity, policy.ScannerOverrides),
                x.SubCategory,
                x.Count,
            })
            .ToList();

        // Typed-unified routing (TFND-175): the issue TYPE on SubCategory wins over the
        // scanner's default bucket, so a Roslyn/Sonar code_smell scores as quality and a
        // Sonar vulnerability scores as SAST — whatever tool found it. Trivy's own
        // "vulnerability" rows are CVEs, not SAST, so security-type routing excludes it.
        bool IsQuality(ScannerKind s, string? sub) =>
            QualitySet.Contains(s) || FindingTypes.IsQualityType(sub);
        bool IsSast(ScannerKind s, string? sub) =>
            !FindingTypes.IsQualityType(sub)
            && (SastSet.Contains(s) || s == ScannerKind.SonarQube   // untyped Sonar rows fail into SAST, never out of the score
                || (FindingTypes.IsSecurityType(sub) && s != ScannerKind.Trivy));

        var sastCrit = findings.Where(x => IsSast(x.Scanner, x.SubCategory) && x.Severity == Severity.Critical).Sum(x => x.Count);
        var sastHigh = findings.Where(x => IsSast(x.Scanner, x.SubCategory) && x.Severity == Severity.High).Sum(x => x.Count);
        var sastMed  = findings.Where(x => IsSast(x.Scanner, x.SubCategory) && x.Severity == Severity.Medium).Sum(x => x.Count);
        var sastLow  = findings.Where(x => IsSast(x.Scanner, x.SubCategory) && x.Severity == Severity.Low).Sum(x => x.Count);

        // TFND-277: what was dismissed out of the two severe SAST counts — a triage verdict or a
        // suppression (Suppressed), or an explicit acceptance (Accepted). The gates show it next
        // to their observed value; nothing scores it. Same routing and the same ceiling as the
        // live counts, or the "N dismissed" would count rows the gate never could have.
        var dismissedSast = (await db.Findings.AsNoTracking()
                .Where(f => cvIds.Contains(f.ComponentVersionId) && !dupeIds.Contains(f.Id)
                    && (f.Status == FindingStatus.Suppressed || f.Status == FindingStatus.Accepted)
                    && (f.Severity == Severity.Critical || f.Severity == Severity.High))
                .GroupBy(f => new { f.Scanner, f.Severity, f.SubCategory })
                .Select(g => new { g.Key.Scanner, g.Key.Severity, g.Key.SubCategory, Count = g.Count() })
                .ToListAsync(ct))
            .Where(x => IsSast(x.Scanner, x.SubCategory))
            .Select(x => (Severity: CapSeverity(x.Scanner, x.Severity, policy.ScannerOverrides), x.Count))
            .ToList();

        var dastCrit = findings.Where(x => DastSet.Contains(x.Scanner) && x.Severity == Severity.Critical).Sum(x => x.Count);
        var dastHigh = findings.Where(x => DastSet.Contains(x.Scanner) && x.Severity == Severity.High).Sum(x => x.Count);
        var dastMed  = findings.Where(x => DastSet.Contains(x.Scanner) && x.Severity == Severity.Medium).Sum(x => x.Count);
        var dastLow  = findings.Where(x => DastSet.Contains(x.Scanner) && x.Severity == Severity.Low).Sum(x => x.Count);

        // TFND-33 … TFND-37. Counted separately from SAST so an OpenAPI style
        // nit reported as High can never reach the criticalSast gate — a gate
        // that fires on a lint warning is a gate a team turns off.
        var qualityHigh = findings.Where(x => IsQuality(x.Scanner, x.SubCategory)
                                           && x.Severity is Severity.Critical or Severity.High).Sum(x => x.Count);
        var qualityMed  = findings.Where(x => IsQuality(x.Scanner, x.SubCategory) && x.Severity == Severity.Medium).Sum(x => x.Count);
        var qualityLow  = findings.Where(x => IsQuality(x.Scanner, x.SubCategory) && x.Severity == Severity.Low).Sum(x => x.Count);

        // TFND-27 — Section 508 / WCAG 2.1 AA. Split at axe's own line: a
        // "critical" there means a control that cannot be operated at all by
        // someone using a screen reader, which is a blocker for federal
        // acceptance rather than a nit.
        var a11ySevere   = findings.Where(x => A11ySet.Contains(x.Scanner)
                                            && x.Severity is Severity.Critical or Severity.High).Sum(x => x.Count);
        var a11yModerate = findings.Where(x => A11ySet.Contains(x.Scanner) && x.Severity == Severity.Medium).Sum(x => x.Count);
        var a11yMinor    = findings.Where(x => A11ySet.Contains(x.Scanner) && x.Severity == Severity.Low).Sum(x => x.Count);

        // Trivy splits across IaC vs secret vs vuln via SubCategory.
        bool IsIac(ScannerKind s, string? sub) => s == ScannerKind.Trivy && (sub is null || sub == "misconfiguration");
        var iacCrit = findings.Where(x => IsIac(x.Scanner, x.SubCategory) && x.Severity == Severity.Critical).Sum(x => x.Count);
        var iacHigh = findings.Where(x => IsIac(x.Scanner, x.SubCategory) && x.Severity == Severity.High).Sum(x => x.Count);

        bool IsSecret(ScannerKind s, string? sub) => s == ScannerKind.TruffleHog
            || (s == ScannerKind.Trivy && sub == "secret");
        var secretsVerified   = findings.Where(x => IsSecret(x.Scanner, x.SubCategory) && x.Severity == Severity.Critical).Sum(x => x.Count);
        var secretsUnverified = findings.Where(x => IsSecret(x.Scanner, x.SubCategory) && x.Severity == Severity.High).Sum(x => x.Count);

        // TFND-213 / RA-5(4) discoverable information. A SECOND query rather than a reuse
        // of the grouping above, because classification is by RULE ID — which alert fired,
        // not how severe it was — and adding rule id to the main grouping would multiply
        // every other count's group-by for one gate's benefit. Restricted to the scanners
        // the registry can classify at all, so this reads a few hundred rows, not a build's
        // whole finding set.
        var exposureScanners = ExposureClasses.Scanners.ToArray();
        var exposureRows = await db.Findings.AsNoTracking()
            .Where(f => cvIds.Contains(f.ComponentVersionId) && f.Status == FindingStatus.Open && !dupeIds.Contains(f.Id))
            .Where(f => exposureScanners.Contains(f.Scanner))
            .GroupBy(f => new { f.Scanner, f.RuleId, f.Severity, f.SubCategory })
            .Select(g => new { g.Key.Scanner, g.Key.RuleId, g.Key.Severity, g.Key.SubCategory, Count = g.Count() })
            .ToListAsync(ct);
        // Capped by the same per-scanner ceiling the counts above use. The live/candidate
        // credential split rides on severity, and an admin who ceilings a secret scanner
        // changes what "verified" means for the verifiedSecrets gate — the two must not
        // then disagree about which secrets are live.
        var exposures = ExposureClasses.Roll(exposureRows.Select(r => (
            new ExposureSignal(r.Scanner, r.RuleId,
                CapSeverity(r.Scanner, r.Severity, policy.ScannerOverrides), r.SubCategory),
            r.Count)));

        // TFND-25 VEX suppression: project-scoped statements take
        // matching vulnerabilities OUT of the CVE counts and the KEV
        // count. Required for the per-build evaluator so VEX changes
        // affect gate decisions as soon as they're authored.
        var vexSuppressed = projectId is { } pid
            ? await vexResolver.SuppressedVulnIdsForProjectAsync(pid, ct)
            : new HashSet<Guid>();

        // CVE severities — Vulnerabilities live on SbomComponents under
        // SbomSnapshots whose CV is in the set.
        var cveBySev = await db.Vulnerabilities.AsNoTracking()
            .Where(v => cvIds.Contains(v.SbomComponent!.SbomSnapshot!.ComponentVersionId))
            .Where(v => !vexSuppressed.Contains(v.Id))
            .GroupBy(v => v.Severity)
            .Select(g => new { Sev = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.Sev, x => x.Count, ct);

        // KEV exposure — count distinct (AdvisoryId, SbomComponentId)
        // tuples where the advisory is on the CISA Known Exploited
        // Vulnerabilities catalog. JOIN on AdvisoryId == CveId; the KEV
        // cache is small (~1k rows) so EF translates this efficiently.
        var kevListedCves = await db.Vulnerabilities.AsNoTracking()
            .Where(v => cvIds.Contains(v.SbomComponent!.SbomSnapshot!.ComponentVersionId))
            .Where(v => !vexSuppressed.Contains(v.Id))
            .Where(v => db.KevAdvisories.Any(k => k.CveId == v.AdvisoryId))
            .CountAsync(ct);

        // SBOM components: count + health buckets + license tiers.
        var snapshots = await db.SbomSnapshots.AsNoTracking()
            .Where(s => cvIds.Contains(s.ComponentVersionId))
            .Select(s => new { s.Id, s.IngestedAt })
            .ToListAsync(ct);
        var snapshotIds = snapshots.Select(s => s.Id).ToList();

        // TFND-182: the build's SBOM age — how long since the most recent SBOM
        // for this build was ingested. Null when no SBOM exists (the sbomAge
        // gate reads that as Unknown, not fresh).
        int? sbomAgeDays = snapshots.Count == 0
            ? null
            : (int)(DateTimeOffset.UtcNow - snapshots.Max(s => s.IngestedAt)).TotalDays;
        var sbomComponents = await db.SbomComponents.AsNoTracking()
            .Where(c => snapshotIds.Contains(c.SbomSnapshotId))
            .Select(c => new
            {
                c.Purl, c.Name, c.Version, c.LatestVersion, c.LatestReleasedAt, c.License, c.DevDependency,
                ProjectName = c.SbomSnapshot!.ComponentVersion!.Project!.Name,
                VulnCount = c.Vulnerabilities.Count,
            })
            .ToListAsync(ct);

        // The global license knowledge base (TFND-222): a human-attested SPDX id
        // for a purl overrides whatever the SBOM carried, so a resolved package
        // classifies by its real license and stops costing "unknown" points.
        var licenseMap = await licenses.MapAsync(ct);

        var stalenessExempt = projectId is { } exPid
            ? await StalenessExemptions.LoadAsync(db, exPid, ct)
            : [];
        var compsCount = sbomComponents.Count;
        var staleCutoff = DateTimeOffset.UtcNow.AddDays(-180);
        int outdated = 0, stale = 0, outdatedDev = 0, staleDev = 0;
        var denied = 0; var strong = 0; var unknown = 0; var licenseObligations = 0;
        foreach (var c in sbomComponents)
        {
            // Vulnerable trumps outdated/stale in the health roll-up;
            // for the scorer's stale-input we only count the strictly
            // outdated rows here, mirroring /aggregates.
            if (c.VulnCount > 0) continue;
            var hasNewer = !string.IsNullOrEmpty(c.LatestVersion) && c.LatestVersion != c.Version;
            if (hasNewer)
            {
                // TFND-226: a filed staleness VEX takes the component out of the score.
                if (StalenessExemptions.Match(stalenessExempt, c.Purl, c.Version) is not null) continue;
                // LatestReleasedAt is the newer version's release date, written by the
                // version-enrichment pass (SbomEnrichmentService) from the package registry —
                // not by the SBOM itself. Null until that pass has seen the package, and then
                // the component is outdated but cannot be called stale.
                var isStale = c.LatestReleasedAt is { } when_ && when_ < staleCutoff;
                outdated++;
                if (isStale) stale++;
                // TFND-321: the dev subset, weighted down by the scorer's devFactor. The
                // producer's flag as recorded at ingest — the one get_dependencies and
                // get_outdated_rollup report — not a guess from the graph.
                if (c.DevDependency)
                {
                    outdatedDev++;
                    if (isStale) staleDev++;
                }
            }
        }
        foreach (var c in sbomComponents)
        {
            // TFND-10 (F9.3): under THIS policy's allow/denylist, not under the
            // built-in table. A policy that says "we have signed off AGPL" and
            // a score that still counts it as denied would be two answers to
            // one question, and the score is the one people act on.
            var effLicense = licenseMap.TryGetValue(c.Purl, out var resolved) ? resolved : c.License;
            var tier = LicensePolicy.Classify(effLicense, policy.Licenses);
            // TFND-275: first-party projects and CI actions are not licence obligations;
            // a declared-dev package still counts if its licence is denied/strong copyleft.
            var scope = Licensing.LicenseScope.Classify(c.Purl, c.Name, c.DevDependency, c.ProjectName);
            if (Licensing.LicenseScope.IsObligation(scope)) licenseObligations++;
            if (!Licensing.LicenseScope.Counts(scope, tier)) continue;
            switch (tier)
            {
                case LicensePolicy.Tier.StrongCopyleft: strong++; break;
                case LicensePolicy.Tier.Denied:         denied++; break;
                case LicensePolicy.Tier.Unknown:        unknown++; break;
            }
        }

        // Coverage: sum across reports tied to these CVs.
        var coverageReports = await db.CoverageReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .Select(r => new { r.CoveredSequences, r.TotalSequences })
            .ToListAsync(ct);
        var coverageMeasured = coverageReports.Count > 0;
        var coveredSeq = coverageReports.Sum(r => r.CoveredSequences);
        var totalSeq = coverageReports.Sum(r => r.TotalSequences);
        var coveragePct = totalSeq == 0 ? 0 : 100.0 * coveredSeq / totalSeq;

        // Tests: sum across reports tied to these CVs.
        var testReports = await db.TestRunReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .Select(r => new { r.TotalCount, r.FailedCount })
            .ToListAsync(ct);
        var testsMeasured = testReports.Count > 0;
        var testsTotal = testReports.Sum(r => r.TotalCount);
        var testsFailed = testReports.Sum(r => r.FailedCount);

        // Which scanner classes left a successful receipt in scope.
        var receipts = await db.ScanRunReceipts.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId) && r.Status == ScanRunStatus.Succeeded)
            .Select(r => r.Scanner)
            .ToListAsync(ct);
        var receiptSet = new HashSet<ScannerKind>(receipts);
        // SonarQube produces both quality and SAST, so its receipt credits either lane.
        var ranSast = SastSet.Any(s => receiptSet.Contains(s)) || receiptSet.Contains(ScannerKind.SonarQube);
        var ranDast = DastSet.Any(s => receiptSet.Contains(s));
        var ranSecrets = receiptSet.Contains(ScannerKind.TruffleHog);
        var ranIac = receiptSet.Contains(ScannerKind.Trivy);
        var ranSbom = compsCount > 0 || receiptSet.Contains(ScannerKind.Syft) || receiptSet.Contains(ScannerKind.OsvScanner);
        var ranCoverage = coverageMeasured;
        // "Did any design-analysis tool run at all". Same honesty rule as every
        // other Ran* flag: a zero from a scanner that never ran is not a clean
        // result, it is an unanswered question.
        var ranQuality = QualitySet.Any(s => receiptSet.Contains(s)) || receiptSet.Contains(ScannerKind.SonarQube);

        // TFND-175 quality-gate verdict from the dedicated /ingest/quality-gate result.
        // The SQ quality gate is COMPOSITE (reliability/security/coverage/maintainability
        // conditions), so on a fail we count the ERROR conditions — a "2 failed" reads
        // truer than "1", and the detail names which ones.
        var qg = await db.QualityGateResults.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .OrderByDescending(r => r.ObservedAt)
            .Select(r => new { r.Status, r.ConditionsJson })
            .FirstOrDefaultAsync(ct);
        var hasQualityGateVerdict = qg != null;
        var qualityGateFailed = 0;
        if (qg is not null && string.Equals(qg.Status, "fail", StringComparison.OrdinalIgnoreCase))
        {
            qualityGateFailed = CountErrorConditions(qg.ConditionsJson);
            if (qualityGateFailed == 0) qualityGateFailed = 1;   // fail with no parsable conditions still blocks
        }

        // TFND-175 analysis-coverage: the producer's authoritative gap list
        // (overall.languagesWithFootprintNoAnalyzer) — a non-empty list blocks.
        var acGap = await db.AnalysisCoverageReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .OrderByDescending(r => r.ObservedAt)
            .Select(r => r.GapLanguages)
            .FirstOrDefaultAsync(ct);
        var hasAnalysisCoverage = await db.AnalysisCoverageReports.AsNoTracking()
            .AnyAsync(r => cvIds.Contains(r.ComponentVersionId), ct);
        var unanalyzedLanguages = string.IsNullOrWhiteSpace(acGap)
            ? 0
            : acGap.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length;
        // CM-8(3) unauthorized components (TFND-211): SBOM components whose purl is on the banned /
        // known-malicious list (and, when the entry names versions, whose version is one of them).
        var sbomPurls = await db.SbomComponents.AsNoTracking()
            .Where(c => db.SbomSnapshots.Any(sn => sn.Id == c.SbomSnapshotId && cvIds.Contains(sn.ComponentVersionId)))
            .Select(c => new { c.Purl, c.Version })
            .ToListAsync(ct);
        var purlKeys = sbomPurls.Select(c => BannedComponentMatcher.Key(c.Purl)).OfType<string>().Distinct().ToArray();
        var banned = purlKeys.Length == 0
            ? []
            : await db.BannedComponents.AsNoTracking()
                .Where(b => b.Active && purlKeys.Contains(b.Purl))
                .Select(b => new { b.Purl, b.Versions })
                .ToListAsync(ct);
        var unauthorizedComponents = sbomPurls
            .Where(c => BannedComponentMatcher.Key(c.Purl) is { } k
                && banned.Any(b => b.Purl == k && BannedComponentMatcher.VersionMatches(b.Versions, c.Version)))
            .Select(c => c.Purl)
            .Distinct()
            .Count();

        // Posture checks (TFND-212): the latest producer-reported state per check for this project.
        // Project-scoped (branch protection / org 2FA are not properties of a commit); absent when the
        // caller did not pass a project.
        IReadOnlyDictionary<string, PostureReading>? posture = projectId is { } postureProjectId
            ? (await db.PostureObservations.AsNoTracking()
                .Where(o => o.ProjectId == postureProjectId)
                .ToListAsync(ct))
                .ToDictionary(o => o.CheckId, o => new PostureReading(o.Status, o.Detail, o.ObservedAt), StringComparer.OrdinalIgnoreCase)
            : null;

        var ranAccessibility = A11ySet.Any(s => receiptSet.Contains(s));
        // TFND-216: an SBOM is inventory; only an SCA scan (OSV/Grype receipt) assesses it. The CVE/KEV
        // gates read this, so a build with an SBOM but no SCA scan is Unknown, not clean.
        var ranSca = ScaSet.Any(s => receiptSet.Contains(s));

        // TFND-30: POA&M past-due count drives the poamPastDue gate.
        // Project-scoped (matches VEX scoping); the /aggregates path
        // also picks this up when it passes a projectId. UtcNow is
        // pinned once for the query so a long-running build doesn't
        // see items flip due mid-evaluation.
        var nowUtc = DateTimeOffset.UtcNow;
        var openPastDuePoams = projectId is { } poamProjectId
            ? await db.PoamItems.AsNoTracking()
                .CountAsync(p => p.ProjectId == poamProjectId
                              && p.ClosedAt == null
                              && (p.Status == PoamStatus.Open || p.Status == PoamStatus.InProgress)
                              && p.ScheduledCompletionDate != null
                              && p.ScheduledCompletionDate < nowUtc, ct)
            : 0;

        // TFND-134. The base image behind these builds, newest inspect wins.
        //
        // Age is measured at the BUILD rather than against today, so the number
        // does not drift upward every time somebody opens the page. "The base
        // image was 400 days old when we shipped this" is a fact about the
        // release; "it is 400 days old now" is a fact about the calendar.
        var images = await db.ContainerImages.AsNoTracking()
            .Where(i => cvIds.Contains(i.ComponentVersionId))
            .Select(i => new { i.InspectedAt, i.BaseImageCreatedAt })
            .ToArrayAsync(ct);

        var ranImageInspect = images.Length > 0;

        // WORST across the versions in scope, not an average. One component
        // shipping on a two-year-old base is a fact an average would dissolve,
        // and it is the one somebody has to act on.
        var baseImageAgeDays = images
            .Where(i => i.BaseImageCreatedAt is not null)
            .Select(i => (int?)Math.Max(0, (int)(i.InspectedAt - i.BaseImageCreatedAt!.Value).TotalDays))
            .DefaultIfEmpty(null)
            .Max();

        // TFND-293: the latest tamp build run of each build in scope — by when it STARTED, falling
        // back to upload time, the same rule as the build-evidence read-back: an old run re-posted
        // later is not the latest. Per build, not across the set: the buildRunSucceeded gate takes
        // the worst of them, so one flavor's failure is not hidden by another's success. Only the
        // columns the gate reads; a build's run history is small (one row per tamp invocation).
        var buildRuns = (await db.BuildRuns.AsNoTracking()
                .Where(r => cvIds.Contains(r.ComponentVersionId))
                .Select(r => new { r.ComponentVersionId, r.Status, r.FirstFailedTarget, r.StartedAt, r.IngestedAt, r.ComponentVersion!.Flavor })
                .ToListAsync(ct))
            .GroupBy(r => r.ComponentVersionId)
            .Select(g => g.OrderByDescending(r => r.StartedAt ?? r.IngestedAt).ThenByDescending(r => r.IngestedAt).First())
            .Select(r => new BuildRunOutcome(r.Status, r.FirstFailedTarget, r.Flavor))
            .ToList();

        // TFND-278: project-wide, not filtered to this CV set — a block holds every build
        // until rotation is attested, including builds where the finding no longer appears.
        var feedReadings = _feeds ??= await feeds.ReadingsAsync(ct);

        var secretBlocks = projectId is { } blockPid
            ? await Triage.TriageCoverage.SecretBlocksAsync(db, blockPid, ct)
            : null;

        return new RiskInputs(
            CveCritical: cveBySev.GetValueOrDefault(Severity.Critical, 0),
            CveHigh:     cveBySev.GetValueOrDefault(Severity.High, 0),
            CveMedium:   cveBySev.GetValueOrDefault(Severity.Medium, 0),
            CveLow:      cveBySev.GetValueOrDefault(Severity.Low, 0),
            KevListedCves: kevListedCves,
            SecretsVerified: secretsVerified, SecretsUnverified: secretsUnverified,
            SastCritical: sastCrit, SastHigh: sastHigh, SastMedium: sastMed, SastLow: sastLow,
            IacCritical: iacCrit, IacHigh: iacHigh,
            CoverageMeasured: coverageMeasured, SequenceCoveragePercent: coveragePct,
            SbomComponents: compsCount, SbomOutdated: outdated, SbomStale: stale,
            TestsMeasured: testsMeasured, TestsTotal: testsTotal, TestsFailed: testsFailed,
            LicenseDenied: denied, LicenseStrongCopyleft: strong, LicenseUnknown: unknown,
            RanSast: ranSast, RanSecrets: ranSecrets, RanIac: ranIac,
            RanSbom: ranSbom, RanCoverage: ranCoverage,
            OpenPastDuePoams: openPastDuePoams,
            DastCritical: dastCrit, DastHigh: dastHigh, DastMedium: dastMed, DastLow: dastLow,
            RanDast: ranDast,
            QualityHigh: qualityHigh, QualityMedium: qualityMed, QualityLow: qualityLow,
            RanQuality: ranQuality,
            A11ySevere: a11ySevere, A11yModerate: a11yModerate, A11yMinor: a11yMinor,
            RanAccessibility: ranAccessibility,
            BaseImageAgeDays: baseImageAgeDays,
            RanImageInspect: ranImageInspect,
            SbomAgeDays: sbomAgeDays,
            RanSca: ranSca,
            QualityGateFailed: qualityGateFailed,
            HasQualityGateVerdict: hasQualityGateVerdict,
            UnanalyzedLanguages: unanalyzedLanguages,
            HasAnalysisCoverage: hasAnalysisCoverage,
            UnauthorizedComponents: unauthorizedComponents,
            Posture: posture,
            DisclosureExposures: exposures.Disclosure,
            FingerprintExposures: exposures.Fingerprint,
            // Either lane answers the question; neither means nobody looked.
            RanExposureAnalysis: ranSecrets || ranDast,
            ExposuresByClass: exposures.ByClass,
            LicenseComponents: licenseObligations,
            SecretBlocks: secretBlocks,
            SastCriticalDismissed: dismissedSast.Where(x => x.Severity == Severity.Critical).Sum(x => x.Count),
            SastHighDismissed: dismissedSast.Where(x => x.Severity == Severity.High).Sum(x => x.Count),
            BuildRuns: buildRuns,
            KevFeed: feedReadings.Kev,
            MaliciousPackageFeed: feedReadings.MaliciousPackages,
            SbomOutdatedDev: outdatedDev,
            SbomStaleDev: staleDev);
    }

    // Per-policy severity ceiling. Default (no override) returns the
    // ingested severity unchanged.
    // How many quality-gate conditions failed (SQ status ERROR) — the composite gate's
    // real failure count. Stored as a JSON array of {Metric, Op, Threshold, Actual, Status}.
    private static int CountErrorConditions(string? conditionsJson)
    {
        if (string.IsNullOrWhiteSpace(conditionsJson)) return 0;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(conditionsJson);
            if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Array) return 0;
            var n = 0;
            foreach (var c in doc.RootElement.EnumerateArray())
                if (c.TryGetProperty("Status", out var s)
                    && string.Equals(s.GetString(), "ERROR", StringComparison.OrdinalIgnoreCase))
                    n++;
            return n;
        }
        catch { return 0; }
    }

    private static Severity CapSeverity(ScannerKind scanner, Severity raw, IReadOnlyDictionary<string, ScannerOverride> overrides)
    {
        if (overrides.TryGetValue(scanner.ToString(), out var ov)
            && ov.SeverityCeiling is { } ceiling
            && raw > ceiling)
        {
            return ceiling;
        }
        return raw;
    }

    private static RiskInputs Empty() => new(
        0, 0, 0, 0, KevListedCves: 0,
        0, 0, 0, 0, 0, 0, 0, 0,
        CoverageMeasured: false, SequenceCoveragePercent: 0,
        SbomComponents: 0, SbomOutdated: 0, SbomStale: 0,
        TestsMeasured: false, TestsTotal: 0, TestsFailed: 0,
        LicenseDenied: 0, LicenseStrongCopyleft: 0, LicenseUnknown: 0,
        RanSast: false, RanSecrets: false, RanIac: false, RanSbom: false, RanCoverage: false,
        OpenPastDuePoams: 0);
}
