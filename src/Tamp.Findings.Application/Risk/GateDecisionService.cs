using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Risk;

public enum GateDecisionStatus { Ok, ProjectNotFound, NoBuilds, NoPolicy }

public sealed record BuildRef(string? CommitSha, string VersionString, DateTimeOffset LatestCreatedAt);

public sealed record GateDecisionResult(
    BuildRef Current,
    BuildRef? Prior,
    double CurrentScore,
    string CurrentBand,
    double? PriorScore,
    string? PriorBand,
    Guid PolicyId,
    string PolicyName,
    GateEvaluation Evaluation,
    EnforcementMode Mode,
    // The scorer's full result for the current build, breakdown included
    // (TFND-236). CurrentScore and CurrentBand above are this result's rounded
    // score and its band, kept because every existing caller reads them.
    //
    // Carried rather than recomputed by whoever wants the breakdown: this
    // service has already built the RiskInputs and run the scorer, and a second
    // caller doing it again would be a second derivation of one number — the
    // "9 gates enabled" bug class, which this service exists to prevent.
    RiskResult CurrentRisk)
{
    /// <summary>The newest build that counts of the current commit (TFND-304): the one build row the
    /// stored project status points at. The verdict itself is the whole commit's.</summary>
    public Guid? CurrentHeadBuildId { get; init; }

    /// <summary>Every build of the current commit that was scored (TFND-317) — the exact set the
    /// inputs below were built from. A reader that lists what is behind a category reads THESE ids
    /// rather than re-resolving "the build" from a sha, which can pick up a pull-request build of
    /// the same commit the gate never judged.</summary>
    public IReadOnlyList<Guid> CurrentBuildIds { get; init; } = [];

    /// <summary>The scorer's inputs for the current build (TFND-317): the counts each category's
    /// sub-score was computed from, so a list of what is behind a category can be checked against
    /// the number it claims to explain.</summary>
    public RiskInputs? CurrentInputs { get; init; }

    /// <summary>The scoring policy the current build was scored against, after the archetype
    /// adjustment (TFND-317) — category weights included, which is what a reader needs to say
    /// which scanner classes the missingScanners category expects.</summary>
    public RiskPolicyConfig? PolicyConfig { get; init; }
}

// Evaluates the latest canonical build of a project against its effective risk
// policy + gates, WITH the prior canonical build for the delta-aware gates, and
// resolves the effective enforcement mode. One implementation shared by the
// cookie-authed dashboard endpoint and the bearer-authed CLI gate endpoint, so
// they cannot drift (the "9 gates enabled" bug class, applied to gating).
public sealed class GateDecisionService
{
    private readonly FindingsDbContext _db;
    private readonly RiskInputsBuilder _inputs;
    private readonly EnforcementResolver _enforcement;
    private readonly Policy.PolicyResolver _resolver;
    private readonly Compliance.ControlDispositionQuery _dispositions;
    private readonly Compliance.ConformanceGateQuery _conformance;

    public GateDecisionService(FindingsDbContext db, RiskInputsBuilder inputs, EnforcementResolver enforcement,
        Policy.PolicyResolver resolver, ScoringPolicyResolver scoring, Compliance.ControlDispositionQuery dispositions,
        Compliance.ConformanceGateQuery conformance)
    {
        _db = db;
        _inputs = inputs;
        _enforcement = enforcement;
        _resolver = resolver;
        _scoring = scoring;
        _dispositions = dispositions;
        _conformance = conformance;
    }

    private readonly ScoringPolicyResolver _scoring;

    public Task<(GateDecisionStatus Status, GateDecisionResult? Result)> ForLatestAsync(
        Guid projectId, CancellationToken ct = default) => ForCommitAsync(projectId, commitSha: null, ct);

    /// <summary>
    /// The same evaluation for a named canonical commit, or for the latest one when
    /// <paramref name="commitSha"/> is null (TFND-317). The prior build is the canonical commit
    /// immediately before it, so a historical commit is judged exactly as it was when it was the
    /// head. A sha that is not a canonical build of the project answers NoBuilds: there is no
    /// canonical build by that name, and this service does not judge pull-request builds.
    /// </summary>
    public async Task<(GateDecisionStatus Status, GateDecisionResult? Result)> ForCommitAsync(
        Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var project = await _db.Projects.AsNoTracking()
            .Include(p => p.Client)
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return (GateDecisionStatus.ProjectNotFound, null);

        // Canonical CV set per (Component, Flavor): most-recent canonical
        // commit's CVs, plus the second-most-recent for delta-aware gates.
        var canonical = await _db.ComponentVersions.AsNoTracking()
            .Where(v => v.ProjectId == projectId
                     && v.PullRequestRef == null
                     && (v.BranchName == null || v.BranchName == "main" || v.BranchName == "master"))
            .Select(v => new { v.Id, v.CommitSha, v.VersionString, v.CreatedAt, v.TelemetryOnly })
            .ToListAsync(ct);

        // TFND-299: only a commit with evidence is a build to judge (EvidencedBuilds), dated by its
        // evidence — telemetry posted later for an old commit must not make it "newer". The commit
        // is then judged on ALL of its builds.
        var byCommit = canonical
            .GroupBy(v => v.CommitSha ?? v.VersionString)
            .Where(g => g.Any(v => !v.TelemetryOnly))
            .Select(g => new
            {
                Key = g.Key,
                CommitSha = g.First().CommitSha,
                VersionString = g.First().VersionString,
                Latest = g.Where(v => !v.TelemetryOnly).Max(v => v.CreatedAt),
                HeadId = g.Where(v => !v.TelemetryOnly).OrderByDescending(v => v.CreatedAt).First().Id,
                CvIds = g.Select(v => v.Id).ToList(),
            })
            .OrderByDescending(g => g.Latest)
            .ToList();
        if (byCommit.Count == 0) return (GateDecisionStatus.NoBuilds, null);
        var at = string.IsNullOrWhiteSpace(commitSha)
            ? 0
            : byCommit.FindIndex(g => string.Equals(g.Key, commitSha.Trim(), StringComparison.OrdinalIgnoreCase));
        if (at < 0) return (GateDecisionStatus.NoBuilds, null);
        var current = byCommit[at];
        var prior = byCommit.Count > at + 1 ? byCommit[at + 1] : null;

        var policy = await _scoring.ForProjectAsync(projectId, ct);

        var currentInputs = await _inputs.BuildAsync(current.CvIds, policy.Config, projectId, ct);
        var currentResult = RiskScorer.Compute(policy.Config, currentInputs);

        RiskInputs? priorInputs = null;
        double? priorScore = null;
        string? priorBand = null;
        if (prior is not null)
        {
            priorInputs = await _inputs.BuildAsync(prior.CvIds, policy.Config, projectId, ct);
            var priorResult = RiskScorer.Compute(policy.Config, priorInputs);
            priorScore = Math.Round(priorResult.Score, 1);
            priorBand = priorResult.Band;
        }

        // The gates the build is judged against are the MERGED three-layer set
        // (ADR 0007): template → client → this project, strictest-wins. For a
        // project with no template or client layer the resolver reproduces its
        // own GatesConfig exactly, so this is behaviour-preserving; a client or
        // template gate now applies to every project under it.
        var gates = await _resolver.EffectiveGatesAsync(projectId, project.GatesConfig, ct);
        // TFND-203: which conditional gates apply is driven by the project's HUMAN-ASSIGNED
        // archetype, NOT the caller-declared component profile — so a web service cannot declare
        // itself a code-package to N/A its DAST/IaC gates. Unclassified fails upward to Service.
        var archetype = await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId).Select(p => p.Archetype).FirstOrDefaultAsync(ct);
        var capability = Tamp.Findings.Domain.Risk.ArchetypeLayers.Capability(archetype);
        // Control coverage for the no-unmapped meta-gate (TFND-185). Only computed
        // when the gate is enabled — the disposition query loads the (large) OSCAL
        // catalog, so a project that does not gate on coverage never pays for it.
        var coverage = gates.Gates.TryGetValue(GateKeys.NoUnmapped, out var nu) && nu.Enabled
            ? await _dispositions.ForProjectAsync(projectId, capability, ct)
            : null;
        // Review-gated ADR-conformance summary for the current build (TFND-191). Only
        // computed when the gate is enabled.
        var conformance = gates.Gates.TryGetValue(GateKeys.AdrConformance, out var ac) && ac.Enabled
            ? await _conformance.ForBuildAsync(projectId, current.CvIds, DateTimeOffset.UtcNow, ct)
            : null;
        var evaluation = GateEvaluator.Evaluate(gates, currentInputs, currentResult.Score, priorInputs, priorScore, capability, coverage, conformance);

        var mode = await _enforcement.ForProjectAsync(projectId, ct);

        return (GateDecisionStatus.Ok, new GateDecisionResult(
            Current: new BuildRef(current.CommitSha, current.VersionString, current.Latest),
            Prior: prior is null ? null : new BuildRef(prior.CommitSha, prior.VersionString, prior.Latest),
            CurrentScore: Math.Round(currentResult.Score, 1),
            CurrentBand: currentResult.Band,
            PriorScore: priorScore,
            PriorBand: priorBand,
            PolicyId: policy.Id ?? Guid.Empty,
            PolicyName: policy.Name,
            Evaluation: evaluation,
            Mode: mode,
            CurrentRisk: currentResult)
        {
            CurrentHeadBuildId = current.HeadId,
            CurrentBuildIds = current.CvIds,
            CurrentInputs = currentInputs,
            PolicyConfig = policy.Config,
        });
    }

}
