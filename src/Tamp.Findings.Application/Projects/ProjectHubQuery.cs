using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// Everything the project hub renders, computed once.
///
/// The hub shows the score, its per-category breakdown and the gate verdicts
/// side by side, and the hand-off is emphatic that they must agree: the "9
/// gates enabled" line that contradicted a computed 10 was a DTO-drift bug,
/// and "sharing the domain types directly with the UI" is the reason the port
/// is worth doing at all.
///
/// So this returns the domain types — <see cref="RiskResult"/> and
/// <see cref="GateEvaluation"/> — rather than flattened DTOs. There is nothing
/// between the scorer and the screen to drift.
/// </summary>
public sealed class ProjectHubQuery
{
    private readonly FindingsDbContext _db;
    private readonly RiskInputsBuilder _inputs;
    private readonly Policy.PolicyResolver _resolver;
    private readonly ScoringPolicyResolver _scoring;
    private readonly Compliance.ControlDispositionQuery _dispositions;
    private readonly Compliance.ConformanceGateQuery _conformance;

    public ProjectHubQuery(FindingsDbContext db, RiskInputsBuilder inputs, Policy.PolicyResolver resolver,
        ScoringPolicyResolver scoring,
        Compliance.ControlDispositionQuery dispositions, Compliance.ConformanceGateQuery conformance)
    {
        _db = db;
        _inputs = inputs;
        _resolver = resolver;
        _scoring = scoring;
        _dispositions = dispositions;
        _conformance = conformance;
    }

    /// <summary>
    /// Resolve a project from its client and project slugs.
    ///
    /// Slugs are what the URL carries, and they are matched case-insensitively
    /// because a link pasted from a chat window should not 404 on capitals.
    /// </summary>
    /// <summary>
    /// Turn a client/project pair of names into a reference, if the reader may
    /// see it (TFND-133).
    ///
    /// THE choke point for the whole UI: every project screen starts here, and
    /// a null return makes the entire subtree unreachable by URL. That is why
    /// the visible set is a required parameter rather than an optional one —
    /// a caller that forgot to pass it would otherwise silently get everything,
    /// which is precisely the defect this closes.
    ///
    /// Returns null rather than throwing for a project outside the boundary, so
    /// the screen renders "no such project". Distinguishing "not yours" from
    /// "does not exist" would confirm that another tenant has a project by that
    /// name, which is the one bit worth withholding.
    /// </summary>
    public async Task<ProjectRef?> ResolveAsync(
        string clientSlug, string projectSlug, VisibleSet visible, CancellationToken ct = default)
    {
        var found = await (
            from p in _db.Projects.AsNoTracking()
            join c in _db.Clients.AsNoTracking() on p.ClientId equals c.Id
            where EF.Functions.ILike(c.Name, clientSlug) && EF.Functions.ILike(p.Name, projectSlug)
            select new ProjectRef(c.Id, c.Name, p.Id, p.Name, p.RiskPolicyId, p.GatesConfig))
            .FirstOrDefaultAsync(ct);

        if (found is null) return null;

        return visible.CanSeeProject(found.ClientId, found.ProjectId) ? found : null;
    }

    /// <summary>
    /// The header's build-activity heatmap (TFND-268): canonical commits per
    /// day or week up to <paramref name="today"/> (UTC). Independent of which
    /// build is on screen — it is the project's cadence, not the build's.
    /// </summary>
    public async Task<BuildActivity.ActivityGrid> ActivityAsync(ProjectRef project, DateOnly today, CancellationToken ct = default)
    {
        var from = new DateTimeOffset(BuildActivity.FetchFrom(today).ToDateTime(TimeOnly.MinValue), TimeSpan.Zero);
        var (times, first) = await CommitHistory.CanonicalCommitTimesAsync(_db, project.ProjectId, from, ct);
        return BuildActivity.Build(times, first, today);
    }

    /// <summary>
    /// Score and gates for a build, or for the latest canonical build when
    /// <paramref name="commitSha"/> is null.
    ///
    /// Returns null when the project has no canonical build at all. That is a
    /// real and common state — a project registered but never scanned — and the
    /// hub has to render it as "no scan" rather than as a zero score, because
    /// "a project with a green score and no recent scan is not healthy".
    /// </summary>
    public async Task<ProjectHubData?> LoadAsync(ProjectRef project, string? commitSha, CancellationToken ct = default)
    {
        var policy = await _scoring.ForProjectAsync(project.ProjectId, ct);

        // The compliance baseline (the client's policy template) is what the header names — the
        // thing an operator thinks of as "our policy" (e.g. FedRAMP High), distinct from the
        // scoring RiskPolicy the bands come from.
        var baseline = await (
            from c in _db.Clients.AsNoTracking()
            where c.Id == project.ClientId && c.PolicyTemplateId != null
            join t in _db.PolicyTemplates.AsNoTracking() on c.PolicyTemplateId equals t.Id
            select t.Name).FirstOrDefaultAsync(ct);

        var builds = await _db.ComponentVersions.AsNoTracking()
            .Where(cv => cv.ProjectId == project.ProjectId)
            .OrderByDescending(cv => cv.CreatedAt)
            .Take(50)
            .ToArrayAsync(ct);

        if (builds.Length == 0) return null;

        // TFND-244: the DEFAULT head is the newest CANONICAL build — main or
        // master, no pull-request ref — which is the build the gate judges.
        //
        // It used to be builds[0], the most recent by CreatedAt whatever its
        // branch. So on a project with an open pull request the dashboard
        // scored the PR build while the CLI gate, asked about the same project
        // at the same moment, answered about main. Those are the two surfaces
        // this class's own comment insists must agree, citing the "9 gates
        // enabled" drift bug as the reason it returns domain types at all.
        //
        // A PR build is still viewable — pass its commitSha — and the result
        // says which kind you are looking at, so "show me the branch I just
        // pushed" survives while the unasked-for default stops being a
        // different answer than the gate's.
        static bool IsCanonical(Domain.Entities.ComponentVersion cv) =>
            cv.PullRequestRef == null
            && (cv.BranchName == null || cv.BranchName == "main" || cv.BranchName == "master");

        var selected = commitSha is null
            ? builds.Where(IsCanonical).ToArray()
            : builds.Where(b => b.CommitSha != null && b.CommitSha.StartsWith(commitSha, StringComparison.OrdinalIgnoreCase)).ToArray();

        // A project whose only builds are from pull-request branches has no
        // canonical head. Falling back to a PR build would reinstate exactly
        // the confusion this fixes, so the hub renders "no scan" — which is the
        // truth about main.
        if (selected.Length == 0) return null;

        // TFND-299: the head is a build that COUNTS (EvidencedBuilds). A build that only
        // ever received telemetry — LLM scan usage — is not one, so a usage post for a
        // newer commit cannot become what the hub (and the badge and public report,
        // which read it) scores. A commit asked for by sha is still shown when all it
        // has is telemetry: that is the truth about that commit, and it was asked for.
        var head = selected.Evidenced().FirstOrDefault()
            ?? (commitSha is null ? null : selected[0]);
        if (head is null) return null;

        // The build under inspection is every component version sharing that
        // commit — a commit can produce several builds distinguished by flavor
        // (net10, web, deployed), and the hub scores the commit, not one flavor.
        var cvIds = selected.Where(b => b.CommitSha == head.CommitSha).Select(b => b.Id).ToArray();

        var inputs = await _inputs.BuildAsync(cvIds, policy.Config, project.ProjectId, ct);
        var result = RiskScorer.Compute(policy.Config, inputs);

        // TFND-134. The images this commit produced, worst base first — the
        // one somebody has to act on. Null when nothing was inspected, which
        // the card renders as "not inspected" rather than as an empty list.
        var images = await ContainerImagesAsync(_db, cvIds, ct);

        // Prior build, for the deltas the hub shows when they are switched on.
        var priorSha = builds.Evidenced().Select(b => b.CommitSha).Distinct()
            .SkipWhile(s => s == head.CommitSha).FirstOrDefault();

        RiskInputs? priorInputs = null;
        double? priorScore = null;
        if (priorSha is not null)
        {
            var priorIds = builds.Where(b => b.CommitSha == priorSha).Select(b => b.Id).ToArray();
            priorInputs = await _inputs.BuildAsync(priorIds, policy.Config, project.ProjectId, ct);
            priorScore = RiskScorer.Compute(policy.Config, priorInputs).Score;
        }

        // The MERGED three-layer gate set (ADR 0007), so the hub and the
        // evidence tiles show the same gates the build is actually judged
        // against. An unconfigured project with no template resolves to zero
        // enabled gates — "clear to ship", honest, and visibly different from
        // "all gates passing".
        var gateConfig = await _resolver.EffectiveGatesAsync(project.ProjectId, project.GatesConfig, ct);
        // TFND-203: gate applicability is driven by the project's HUMAN-ASSIGNED archetype, not the
        // caller-declared component profile — so a service can't dodge its web/iac gates by
        // declaring itself a code-package. Unclassified fails upward to Service.
        var archetype = await _db.Projects.AsNoTracking()
            .Where(p => p.Id == project.ProjectId).Select(p => p.Archetype).FirstOrDefaultAsync(ct);
        var capability = ArchetypeLayers.Capability(archetype);
        // Control coverage for the no-unmapped meta-gate (TFND-185). Computed once
        // per request and only when the gate is enabled (the disposition query
        // loads the large OSCAL catalog). The meta-gate verdict depends only on the
        // unmapped count, which is capability-independent, so one build-independent
        // computation is correct for the current build and every history row.
        var coverage = gateConfig.Gates.TryGetValue(GateKeys.NoUnmapped, out var nu) && nu.Enabled
            ? await _dispositions.ForProjectAsync(project.ProjectId, capability, ct)
            : null;
        // Review-gated ADR-conformance summary (TFND-191), per build, only when enabled.
        var conformanceEnabled = gateConfig.Gates.TryGetValue(GateKeys.AdrConformance, out var ac) && ac.Enabled;
        var conformance = conformanceEnabled
            ? await _conformance.ForBuildAsync(project.ProjectId, cvIds, DateTimeOffset.UtcNow, ct)
            : null;
        var gates = GateEvaluator.Evaluate(gateConfig, inputs, result.Score, priorInputs, priorScore, capability, coverage, conformance);

        var history = await BuildHistoryAsync(project, policy.Config, gateConfig, builds, coverage, conformanceEnabled, capability, ct);

        // Coverage banding anchors (shared by the header strip and the public badge): the score's
        // target and the gate's floor. Fall back to sensible defaults when a policy omits them.
        var coverageTarget = policy.Config.Categories.TryGetValue(RiskCategoryNames.Coverage, out var covCat)
            && covCat.Weights.TryGetValue("targetPercent", out var tgt) ? tgt : 80;
        var coverageFloor = gateConfig.Gates.TryGetValue(GateKeys.CoverageFloor, out var cf)
            && cf.Enabled && cf.Threshold is { } thr ? thr : Math.Max(0, coverageTarget - 10);

        return new ProjectHubData(project, head.CommitSha, head.VersionString, head.CreatedAt,
            policy.Name, baseline, coverageTarget, coverageFloor, result, gates, inputs, history, images,
            IsCanonicalBuild: IsCanonical(head),
            BranchName: head.BranchName,
            PullRequestRef: head.PullRequestRef)
        {
            PolicyConfig = policy.Config,
        };
    }

    /// <summary>
    /// The container images a set of builds produced, worst base first (TFND-134). Shared with the
    /// agent surface's baseImageAge list (TFND-317) so the card and the agent read one query. The
    /// age is measured at inspect time, the same way RiskInputsBuilder measures it for the score.
    /// </summary>
    public static async Task<IReadOnlyList<ContainerImageRow>> ContainerImagesAsync(
        FindingsDbContext db, IReadOnlyCollection<Guid> cvIds, CancellationToken ct)
    {
        return (await db.ContainerImages.AsNoTracking()
                .Where(i => cvIds.Contains(i.ComponentVersionId))
                .Select(i => new
                {
                    i.Reference, i.Digest, i.CreatedAt, i.OsFamily, i.OsVersion,
                    i.BaseImageReference, i.BaseImageDigest, i.BaseImageCreatedAt, i.InspectedAt,
                })
                .ToArrayAsync(ct))
            .Select(i => new ContainerImageRow(
                i.Reference, i.Digest, i.CreatedAt, i.OsFamily, i.OsVersion,
                i.BaseImageReference, i.BaseImageDigest, i.BaseImageCreatedAt,
                i.BaseImageCreatedAt is { } baseCreated
                    ? Math.Max(0, (int)(i.InspectedAt - baseCreated).TotalDays)
                    : null))
            .OrderByDescending(i => i.BaseImageAgeInDays ?? -1)
            .ThenBy(i => i.Reference, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// The last few canonical builds, each scored and gated.
    ///
    /// Capped at six on purpose. This is the one genuinely expensive part of
    /// the hub — every row is a full RiskInputs build plus a scorer and gate
    /// pass — and the design asks for six. Raising the cap makes the hub
    /// quadratically slower on projects with long histories, which is exactly
    /// the projects whose history is worth reading.
    /// </summary>
    private async Task<IReadOnlyList<BuildHistoryRow>> BuildHistoryAsync(
        ProjectRef project,
        RiskPolicyConfig config,
        ProjectGatesConfig gateConfig,
        IReadOnlyList<Domain.Entities.ComponentVersion> builds,
        Domain.Compliance.ControlCoverage? coverage,
        bool conformanceEnabled,
        Domain.Compliance.ComponentCapability capability,   // TFND-203: archetype-derived, per project
        CancellationToken ct)
    {
        // Canonical commits only (TFND-244), matching the head above and the
        // gate. A trend line that mixed PR builds into main's history would
        // show movement nobody shipped.
        // Commits with evidence only (TFND-299): a usage-only commit is not a build.
        var shas = builds
            .Evidenced()
            .Where(b => b.PullRequestRef == null
                     && (b.BranchName == null || b.BranchName == "main" || b.BranchName == "master"))
            .Select(b => b.CommitSha)
            .Where(s => s is not null)
            .Distinct()
            .Take(6)
            .ToArray();

        var rows = new List<BuildHistoryRow>(shas.Length);
        double? previousScore = null;

        // Oldest first so each row's delta is against the build before it, then
        // reversed for display — newest at the top is what a reader scans.
        foreach (var sha in shas.Reverse())
        {
            var ids = builds.Where(b => b.CommitSha == sha).Select(b => b.Id).ToArray();
            var inputs = await _inputs.BuildAsync(ids, config, project.ProjectId, ct);
            var scored = RiskScorer.Compute(config, inputs);
            var conformance = conformanceEnabled
                ? await _conformance.ForBuildAsync(project.ProjectId, ids, DateTimeOffset.UtcNow, ct)
                : null;
            var gates = GateEvaluator.Evaluate(gateConfig, inputs, scored.Score, prior: null, priorScore: previousScore, capability, coverage, conformance);

            var head = builds.Evidenced().First(b => b.CommitSha == sha);
            rows.Add(new BuildHistoryRow(
                sha!, head.BranchName, head.VersionString, head.CreatedAt,
                scored.Score, previousScore is null ? null : scored.Score - previousScore,
                inputs.CoverageMeasured ? inputs.SequenceCoveragePercent : null,
                gates, scored.Breakdown));

            previousScore = scored.Score;
        }

        rows.Reverse();
        return rows;
    }

}

/// <summary>
/// A project located from its URL slugs.
///
/// Gates hang off the PROJECT, not the policy — a policy defines how to score,
/// the project decides what blocks a release with it. Two projects can share
/// Tamp Standard v1 and gate differently.
/// </summary>
public sealed record ProjectRef(
    Guid ClientId, string ClientName, Guid ProjectId, string ProjectName,
    Guid? RiskPolicyId, ProjectGatesConfig? GatesConfig);

/// <summary>
/// The hub's data, in domain types.
///
/// Deliberately NOT flattened into DTOs: the score, its breakdown and the gate
/// verdicts have to agree with each other on screen, and every flattening step
/// is somewhere they could stop agreeing.
/// </summary>
public sealed record ProjectHubData(
    ProjectRef Project,
    string? CommitSha,
    string VersionString,
    DateTimeOffset BuiltAt,
    string PolicyName,
    /// <summary>The client's compliance template (e.g. "FedRAMP High"), or null if none is set.</summary>
    string? ComplianceBaseline,
    /// <summary>Coverage % the score wants (green at/above); the gate floor (yellow down to it).</summary>
    double CoverageTarget,
    double CoverageFloor,
    RiskResult Risk,
    GateEvaluation Gates,
    RiskInputs Inputs,
    IReadOnlyList<BuildHistoryRow> History,
    /// <summary>Images this commit produced (TFND-134). Empty when none was inspected.</summary>
    IReadOnlyList<ContainerImageRow> Images,
    /// <summary>
    /// The build on screen is a canonical one — main or master, no pull-request
    /// ref — and therefore the build the gate judges (TFND-244).
    ///
    /// False only when a caller asked for a specific non-canonical commit. The
    /// default head is always canonical, so a reader who navigated here without
    /// a commitSha is looking at the gated build. Surfaced rather than inferred
    /// because "is this the verdict that blocks my release" is the question the
    /// page is most often opened to answer.
    /// </summary>
    bool IsCanonicalBuild = true,
    string? BranchName = null,
    string? PullRequestRef = null)
{
    /// <summary>
    /// The scoring policy <see cref="Risk"/> was computed under (TFND-321), so a category page can
    /// show the scorer's working with the weights that produced the number rather than resolving
    /// a policy of its own. Null only where the data was not built by <see cref="ProjectHubQuery"/>.
    /// </summary>
    public RiskPolicyConfig? PolicyConfig { get; init; }

    /// <summary>
    /// The sbomStaleness sub-score's working for this build (TFND-321) — runtime and dev counts,
    /// the dev factor and the weights — from <see cref="RiskScorer.SbomStaleness"/>, the same
    /// derivation the scorer used for <see cref="Risk"/>. Null without a policy to read weights
    /// from. A policy with no sbomStaleness category reads as weightless, as the scorer reads it.
    /// </summary>
    public SbomStalenessTerms? SbomStalenessTerms => PolicyConfig is { } pc
        ? RiskScorer.SbomStaleness(
            pc.Categories.TryGetValue(RiskCategoryNames.SbomStaleness, out var cat)
                ? cat.Weights : new Dictionary<string, double>(),
            Inputs)
        : null;

    /// <summary>
    /// What to tell a reader looking at a build the gate does not judge, or null
    /// when they are on the gated one (TFND-244).
    ///
    /// A property rather than markup, so the sentence is testable. The hub
    /// renders it verbatim: deciding what to say is a judgement about the
    /// evidence, and putting a judgement in a Razor template is how it ends up
    /// untested and then wrong.
    /// </summary>
    public string? NotGatedNote =>
        IsCanonicalBuild ? null
        : PullRequestRef is { Length: > 0 } pr
            ? $"Pull request #{pr} — gates judge the latest build on main. "
              + "This page scores the commit you asked for."
        : BranchName is { Length: > 0 } branch
            ? $"Branch {branch} — gates judge the latest build on main. "
              + "This page scores the commit you asked for."
            // No branch and no PR ref, yet not canonical: nothing identifies
            // the build beyond its commit, so do not invent a label for it.
            : "Gates judge the latest build on main. This page scores the commit you asked for.";
}

/// <summary>
/// One image a build produced, and the base image behind it (TFND-134).
///
/// Age is measured at the BUILD rather than against today, so the number does
/// not drift upward every time somebody opens the page. "The base image was 400
/// days old when we shipped this" is a fact about the release.
/// </summary>
public sealed record ContainerImageRow(
    string Reference,
    string? Digest,
    DateTimeOffset? CreatedAt,
    string? OsFamily,
    string? OsVersion,
    string? BaseImageReference,
    string? BaseImageDigest,
    DateTimeOffset? BaseImageCreatedAt,
    int? BaseImageAgeInDays);

/// <summary>
/// One row of the build-history table. Carries the whole GateEvaluation rather
/// than a pass/fail tally, because the tally has three parts now and
/// reconstructing it from two would drop every Unknown.
/// </summary>
public sealed record BuildHistoryRow(
    string CommitSha,
    string? Branch,
    string VersionString,
    DateTimeOffset IngestedAt,
    double Score,
    double? Delta,
    double? CoveragePercent,
    GateEvaluation Gates,
    // The per-category breakdown for this build, so a category-detail page can trend one
    // category's contribution across builds without recomputing (TFND-40 phase 3, §3 trend).
    IReadOnlyList<RiskCategoryBreakdown> Breakdown);
