using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// The verdict a write-back reports for one build, and the link it points back with (TFND-309).
///
/// Moved, unchanged, out of GitHubCheckPublisher (TFND-23 / TFND-154 / TFND-299), so the GitHub check
/// run and every other kind's commit status are scored by ONE evaluation: the same build, the same
/// prior canonical baseline, the same policy, the same gates. A status on Forgejo and a check on GitHub
/// that disagreed about one commit would each be a reason to trust neither.
/// </summary>
internal static class BuildEvaluator
{
    /// <summary>One build's gates, its score and the policy that produced the score.</summary>
    internal sealed record Evaluation(GateEvaluation Gates, double Score, string Band, string PolicyName);

    public static async Task<Evaluation?> EvaluateAsync(
        FindingsDbContext db, RiskInputsBuilder builder, ScoringPolicyResolver scoring,
        Project project, string commitSha, CancellationToken ct)
    {
        // The build we were asked about — by commit, so a PR head commit still
        // gets a check (which is exactly where branch protection reads it), not
        // only canonical main builds.
        var currentCvs = await db.ComponentVersions.AsNoTracking()
            .Where(v => v.ProjectId == project.Id && v.CommitSha == commitSha)
            .Select(v => new { v.Id, v.CreatedAt })
            .ToListAsync(ct);
        if (currentCvs.Count == 0) return null;

        var currentLatest = currentCvs.Max(v => v.CreatedAt);
        var currentCvIds = currentCvs.Select(v => v.Id).ToList();

        // TFND-154: resolve a PRIOR canonical baseline so the delta-aware gates
        // (riskScoreRegression, coverageRegression) actually fire — the previous
        // version evaluated with prior:null, so they always passed here while
        // the dashboard computed a real delta. Prior = the most recent canonical
        // (non-PR main/master) build older than this one, on a different commit.
        // Only a commit with evidence can be the baseline (TFND-299): a usage-only commit
        // is not a build, and comparing against its empty inputs would invent a delta.
        // Dated by its evidence, read as all of its builds — the same rule as the gate.
        var canonical = await db.ComponentVersions.AsNoTracking()
            .Where(v => v.ProjectId == project.Id
                     && v.CommitSha != commitSha
                     && v.PullRequestRef == null
                     && (v.BranchName == null || v.BranchName == "main" || v.BranchName == "master"))
            .Select(v => new { v.Id, v.CommitSha, v.VersionString, v.CreatedAt, v.TelemetryOnly })
            .ToListAsync(ct);

        var prior = canonical
            .GroupBy(v => v.CommitSha ?? v.VersionString)
            .Where(g => g.Any(v => !v.TelemetryOnly))
            .Select(g => new { Latest = g.Where(v => !v.TelemetryOnly).Max(v => v.CreatedAt), CvIds = g.Select(v => v.Id).ToList() })
            .Where(g => g.Latest < currentLatest)
            .OrderByDescending(g => g.Latest)
            .FirstOrDefault();

        var policy = await scoring.ForProjectAsync(project.Id, ct);

        var inputs = await builder.BuildAsync(currentCvIds, policy.Config, project.Id, ct);
        var result = RiskScorer.Compute(policy.Config, inputs);

        RiskInputs? priorInputs = null;
        double? priorScore = null;
        if (prior is not null)
        {
            priorInputs = await builder.BuildAsync(prior.CvIds, policy.Config, project.Id, ct);
            priorScore = Math.Round(RiskScorer.Compute(policy.Config, priorInputs).Score, 1);
        }

        var gates = GateEvaluator.Evaluate(
            project.GatesConfig ?? ProjectGatesDefaults.Empty(),
            inputs, result.Score, priorInputs, priorScore);

        return new Evaluation(gates, Math.Round(result.Score, 1), result.Band, policy.Name);
    }

    /// <summary>
    /// Where the check's "Details" link points.
    ///
    /// Null when this instance does not know its own URL, which is honest: a
    /// link built from a guess lands the reader on a host that does not answer,
    /// and a broken link on a pull request is worse than none.
    /// </summary>
    public static string? DetailsUrl(string? instanceUrl, Project project, string commitSha) =>
        string.IsNullOrWhiteSpace(instanceUrl) || project.Client is null
            ? null
            : $"{instanceUrl.TrimEnd('/')}/c/{Uri.EscapeDataString(project.Client.Name)}"
              + $"/p/{Uri.EscapeDataString(project.Name)}/build/{Uri.EscapeDataString(commitSha)}";
}
