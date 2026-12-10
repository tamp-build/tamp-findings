using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// One project's dated trend: score, per-category points and coverage for every canonical
/// commit in a TIME window (TFND-269, TFND-280).
///
/// Every trend used to be "the last N builds" — six on the hub, twelve inside 30 days on the
/// portfolio, six on a category page — drawn with no dates and spaced by index. "+12.6 over 6
/// builds" was really eight weeks, and three of the six points were 26 minutes apart. Scott's
/// decision (2026-12-08): every trend is a time window, the same one the history tables use
/// (<see cref="CommitHistory.DefaultWindow"/>), one point per canonical COMMIT so a commit
/// posted as four flavors is one point, not four.
///
/// Scores come from <see cref="Domain.Entities.ScoreSnapshot"/>s computed under the policy in
/// force now — a trend that mixed two policies' scores would show movement nobody caused.
/// A commit without one is scored and stored (<see cref="ScoreSnapshotService.BackfillAsync"/>),
/// newest first, at most <see cref="BackfillBudget"/> per load; the rest are counted in
/// <see cref="ProjectTrend.Unscored"/> and drawn as absent, never guessed.
/// </summary>
public sealed class ProjectTrendQuery(FindingsDbContext db, Risk.ScoringPolicyResolver scoring, ScoreSnapshotService snapshots)
{
    /// <summary>
    /// Live scores per load. Each is a full RiskInputs + scorer pass; a 90-day window on a
    /// busy project can hold a hundred commits from before snapshots existed, and scoring all
    /// of them on one page view is the cost the snapshot table was built to remove. Twelve is
    /// what the portfolio trend already allowed itself.
    /// </summary>
    public const int BackfillBudget = 12;

    /// <param name="projectId">The project.</param>
    /// <param name="since">Window start; default now − <see cref="CommitHistory.DefaultWindow"/>.</param>
    /// <param name="coverage">Also read coverage %. The portfolio, which loads this for every
    /// project in the estate, plots only the score and skips the query.</param>
    /// <param name="policyName">The project's current scoring-policy name when the caller has
    /// already resolved it (the portfolio has); resolved here otherwise.</param>
    /// <param name="ct">Cancellation.</param>
    public async Task<ProjectTrend> LoadAsync(Guid projectId, DateTimeOffset? since = null,
        bool coverage = true, string? policyName = null, CancellationToken ct = default)
    {
        var window = await CommitHistory.CanonicalCommitsAsync(db, projectId, since, ct);
        if (window.Commits.Count == 0) return new ProjectTrend([], window.Since, window.Truncated, 0);

        policyName ??= (await scoring.ForProjectAsync(projectId, ct)).Name;
        var shas = window.Commits.Select(c => c.CommitSha).ToArray();
        var snaps = await db.ScoreSnapshots.AsNoTracking()
            .Where(s => s.ProjectId == projectId && shas.Contains(s.CommitSha) && s.PolicyName == policyName)
            .Select(s => new { s.CommitSha, s.Score, s.Breakdown })
            .ToListAsync(ct);
        var scored = snaps.ToDictionary(s => s.CommitSha, s => (Score: s.Score, Breakdown: (IReadOnlyDictionary<string, double>)s.Breakdown));

        // Newest first: the end of the line is what a reader looks at. A lone commit is not a
        // trend, so it is never worth a live score — the portfolio asks this for every project
        // in the estate, and most young projects have exactly one.
        var budget = window.Commits.Count < 2 ? 0 : BackfillBudget;
        foreach (var commit in window.Commits)
        {
            if (budget == 0) break;
            if (scored.ContainsKey(commit.CommitSha)) continue;
            budget--;
            try
            {
                if (await snapshots.BackfillAsync(projectId, commit.CommitSha, ct) is { } snap)
                    scored[commit.CommitSha] = (snap.Score, snap.Breakdown);
            }
            catch (DbUpdateException ex)
            {
                // BackfillAsync already turns a lost insert race into an update; anything still
                // failing must not take the page down. The point stays unscored for this load;
                // detach so a later SaveChanges in this scope does not retry the write.
                foreach (var entry in ex.Entries) entry.State = EntityState.Detached;
            }
        }

        // Coverage is summed across all of a commit's reports, exactly as RiskInputsBuilder
        // does, so a point on the trend matches the number the score and the gate read.
        var cvToSha = window.Commits
            .SelectMany(c => c.ComponentVersionIds.Select(id => (id, c.CommitSha)))
            .ToDictionary(x => x.id, x => x.CommitSha);
        var cvIds = cvToSha.Keys.ToArray();
        var reports = !coverage ? [] : await db.CoverageReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .Select(r => new { r.ComponentVersionId, r.CoveredSequences, r.TotalSequences, r.CoveredBranches, r.TotalBranches })
            .ToListAsync(ct);
        var percents = reports
            .GroupBy(r => cvToSha[r.ComponentVersionId])
            .ToDictionary(g => g.Key, g =>
            {
                int cs = g.Sum(r => r.CoveredSequences), ts = g.Sum(r => r.TotalSequences);
                int cb = g.Sum(r => r.CoveredBranches), tb = g.Sum(r => r.TotalBranches);
                return (Line: ts == 0 ? 0 : 100.0 * cs / ts,
                        // No branches at all is "no branch figure", not 0% of them.
                        Branch: tb == 0 ? (double?)null : 100.0 * cb / tb);
            });

        var points = window.Commits
            .OrderBy(c => c.BuiltAt)
            .Select(c =>
            {
                var has = scored.TryGetValue(c.CommitSha, out var s);
                var measured = percents.TryGetValue(c.CommitSha, out var cov);
                return new ProjectTrendPoint(c.CommitSha, c.BuiltAt,
                    has ? s.Score : null, has ? s.Breakdown : null,
                    measured ? cov.Line : null, measured ? cov.Branch : null);
            })
            .ToArray();

        return new ProjectTrend(points, window.Since, window.Truncated, points.Count(p => p.Score is null));
    }

    /// <summary>
    /// Score trends for many projects at once, for the portfolio (TFND-304): one query for every
    /// project's canonical commits in the window, one for their snapshots. The same points
    /// <see cref="LoadAsync"/> draws with <c>coverage: false</c>, except that nothing is scored
    /// here — a commit with no snapshot under the project's current policy is drawn as absent and
    /// counted in <see cref="ProjectTrend.Unscored"/>. Backfill is the refresh worker's job; a
    /// screen that lists the estate cannot afford to score it.
    /// </summary>
    /// <param name="policyNames">Each project's current scoring-policy name — the one its stored
    /// status was computed under. Projects not in this map get no trend.</param>
    /// <param name="since">Window start; default now − <see cref="CommitHistory.DefaultWindow"/>.</param>
    /// <param name="ct">Cancellation.</param>
    public async Task<IReadOnlyDictionary<Guid, ProjectTrend>> LoadManyAsync(
        IReadOnlyDictionary<Guid, string> policyNames, DateTimeOffset? since = null, CancellationToken ct = default)
    {
        var from = since ?? DateTimeOffset.UtcNow - CommitHistory.DefaultWindow;
        var ids = policyNames.Keys.ToArray();
        var windows = await CommitHistory.CanonicalCommitHeadsAsync(db, ids, from, ct);

        var withCommits = windows.Keys.ToArray();
        var shas = windows.Values.SelectMany(w => w.Commits.Select(c => c.CommitSha)).Distinct().ToArray();
        var snaps = withCommits.Length == 0 ? [] : await db.ScoreSnapshots.AsNoTracking()
            .Where(s => withCommits.Contains(s.ProjectId) && shas.Contains(s.CommitSha))
            .Select(s => new { s.ProjectId, s.CommitSha, s.Score, s.Breakdown, s.PolicyName })
            .ToListAsync(ct);
        var scored = snaps
            .Where(s => policyNames.TryGetValue(s.ProjectId, out var name) && s.PolicyName == name)
            .ToDictionary(s => (s.ProjectId, s.CommitSha), s => (s.Score, Breakdown: (IReadOnlyDictionary<string, double>)s.Breakdown));

        var result = new Dictionary<Guid, ProjectTrend>(ids.Length);
        foreach (var id in ids)
        {
            if (!windows.TryGetValue(id, out var window))
            {
                result[id] = new ProjectTrend([], from, false, 0);
                continue;
            }
            var points = window.Commits
                .OrderBy(c => c.BuiltAt)
                .Select(c => scored.TryGetValue((id, c.CommitSha), out var s)
                    ? new ProjectTrendPoint(c.CommitSha, c.BuiltAt, s.Score, s.Breakdown, null, null)
                    : new ProjectTrendPoint(c.CommitSha, c.BuiltAt, null, null, null, null))
                .ToArray();
            result[id] = new ProjectTrend(points, from, window.Truncated, points.Count(p => p.Score is null));
        }
        return result;
    }
}

/// <summary>A project's trend over a time window.</summary>
/// <param name="Points">One per canonical commit, OLDEST first (left to right on a chart).</param>
/// <param name="Since">Start of the window.</param>
/// <param name="Truncated">The window held more commits than <see cref="CommitHistory.MaxCommits"/>.</param>
/// <param name="Unscored">Commits with no score yet (over the backfill budget); filled in on later loads.</param>
public sealed record ProjectTrend(IReadOnlyList<ProjectTrendPoint> Points, DateTimeOffset Since, bool Truncated, int Unscored);

/// <summary>One commit on a trend.</summary>
/// <param name="CommitSha">Full commit sha.</param>
/// <param name="BuiltAt">When the commit was first ingested — the x axis.</param>
/// <param name="Score">Risk score under the current policy, or null when not yet scored.</param>
/// <param name="Breakdown">Per-category points cost (category key → contribution), with the score.</param>
/// <param name="LinePercent">Line (sequence) coverage %, or null when no coverage was ingested.</param>
/// <param name="BranchPercent">Branch coverage %, or null when not measured or the code has no branches.</param>
public sealed record ProjectTrendPoint(
    string CommitSha, DateTimeOffset BuiltAt, double? Score, IReadOnlyDictionary<string, double>? Breakdown,
    double? LinePercent, double? BranchPercent);
