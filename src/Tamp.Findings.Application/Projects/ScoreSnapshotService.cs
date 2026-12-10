using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// Writes a build's <see cref="ScoreSnapshot"/> at ingest (TFND-176): evidence lands → rescore
/// the whole commit under the project's current policy → upsert one snapshot per (project, commit).
/// The portfolio trend and per-build history then read the score back instead of recomputing a
/// full RiskInputs + scorer pass per point on every view.
///
/// Scores the WHOLE commit (all its component versions), exactly as the hub and the gate
/// do, so the stored score matches what a live read would compute.
///
/// It is also the project-status hook for evidence (TFND-304): every caller here is a writer whose
/// change can move the project's verdict — each ingest endpoint, triage, the suppression-expiry
/// sweep — so after the snapshot it re-derives the project's stored status
/// (<see cref="ProjectStatusService.ProjectChangedAsync"/>). One hook, not one per endpoint.
/// </summary>
public sealed class ScoreSnapshotService(FindingsDbContext db, RiskInputsBuilder inputs, Risk.ScoringPolicyResolver scoring,
    BuildUpdateNotifier notifier, ProjectStatusService status)
{
    /// <summary>Snapshot the build a component version belongs to, and refresh the project's stored
    /// status. The uniform ingest hook — each ingest endpoint has a resolved CV in hand. The snapshot
    /// is skipped when the build has no commit sha; the status refresh is not, because such a build
    /// can still be the one the gate judges.</summary>
    public async Task RecordForBuildAsync(Guid componentVersionId, CancellationToken ct = default)
    {
        var cv = await db.ComponentVersions.AsNoTracking()
            .Where(v => v.Id == componentVersionId)
            .Select(v => new { v.CommitSha, ProjectId = v.ProjectId })
            .FirstOrDefaultAsync(ct);
        if (cv is null) return;
        if (string.IsNullOrWhiteSpace(cv.CommitSha))
        {
            await status.ProjectChangedAsync(cv.ProjectId, ct);
            return;
        }
        await RecordForCommitAsync(cv.ProjectId, cv.CommitSha!, ct);
    }

    public async Task RecordForCommitAsync(Guid projectId, string commitSha, CancellationToken ct = default)
    {
        var snapshot = await UpsertAsync(projectId, commitSha, ct);
        // Status before the announcement, so anything that reacts to "new build" reads the new verdict.
        await status.ProjectChangedAsync(projectId, ct);
        if (snapshot is not null) notifier.Publish(projectId);
    }

    /// <summary>
    /// Score a commit that has no current-policy snapshot and store it, WITHOUT announcing a
    /// new build (TFND-269). The dated trends read a 90-day window of snapshots, and commits
    /// ingested before snapshots existed (or under a since-replaced policy) have none; a trend
    /// that scores them once and keeps the result fills that gap after a page view or two,
    /// where re-scoring on every view would make the window unaffordable. Nothing was
    /// ingested, so the "new build" banner must not fire.
    /// </summary>
    public Task<ScoreSnapshot?> BackfillAsync(Guid projectId, string commitSha, CancellationToken ct = default) =>
        UpsertAsync(projectId, commitSha, ct);

    private async Task<ScoreSnapshot?> UpsertAsync(Guid projectId, string commitSha, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(commitSha)) return null;

        var cvs = await db.ComponentVersions.AsNoTracking()
            .Where(v => v.CommitSha == commitSha
                && v.ProjectId == projectId)
            .Select(v => new { v.Id, v.CreatedAt, v.TelemetryOnly })
            .ToListAsync(ct);
        // TFND-299: a commit with nothing but telemetry is not a build. Scoring it would put a
        // point on every trend that reads as a measured (and badly unknown) build.
        if (!cvs.Any(x => !x.TelemetryOnly)) return null;

        var ids = cvs.Select(x => x.Id).ToArray();
        var builtAt = cvs.Max(x => x.CreatedAt);
        var (config, policyName) = await ResolvePolicyAsync(projectId, ct);

        var built = await inputs.BuildAsync(ids, config, projectId, ct);
        var result = RiskScorer.Compute(config, built);
        var breakdown = result.Breakdown.ToDictionary(x => x.Key, x => x.Contribution);
        var coverage = built.CoverageMeasured ? built.SequenceCoveragePercent : (double?)null;
        var now = DateTimeOffset.UtcNow;

        void Apply(ScoreSnapshot x)
        {
            x.Score = result.Score; x.Band = result.Band; x.CoveragePercent = coverage;
            x.Breakdown = breakdown; x.BuiltAt = builtAt; x.ComputedAt = now; x.PolicyName = policyName;
        }

        var snap = await db.ScoreSnapshots
            .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.CommitSha == commitSha, ct);
        if (snap is not null)
        {
            Apply(snap);
            await db.SaveChangesAsync(ct);
            return snap;
        }

        snap = new ScoreSnapshot { ProjectId = projectId, CommitSha = commitSha };
        Apply(snap);
        db.ScoreSnapshots.Add(snap);
        try
        {
            await db.SaveChangesAsync(ct);
            return snap;
        }
        catch (DbUpdateException)
        {
            // Lost an insert race on the unique (project, commit) index — since TFND-269 a trend
            // backfill and an ingest (or two viewers) can both find no row and both insert. The
            // row exists now: update it instead, so neither caller fails and there is still one.
            db.Entry(snap).State = EntityState.Detached;
            var existing = await db.ScoreSnapshots
                .FirstOrDefaultAsync(s => s.ProjectId == projectId && s.CommitSha == commitSha, ct);
            if (existing is null) throw;   // not a race: a real failure
            Apply(existing);
            await db.SaveChangesAsync(ct);
            return existing;
        }
    }

    private async Task<(RiskPolicyConfig Config, string Name)> ResolvePolicyAsync(Guid projectId, CancellationToken ct)
    {
        var resolved = await scoring.ForProjectAsync(projectId, ct);
        return (resolved.Config, resolved.Name);
    }
}
