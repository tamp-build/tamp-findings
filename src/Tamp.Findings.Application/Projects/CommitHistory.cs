using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// One project's canonical history as COMMITS, not build rows (TFND-271).
///
/// A commit is ingested as several <c>ComponentVersion</c>s — one per flavor
/// (tamp-findings posts <c>net10</c>, <c>web</c>, <c>deployed</c> and an
/// unflavored one for every commit), and each scanner reports against the
/// flavor it ran on. Every history table used to list those rows, so each
/// commit appeared up to four times, three of them reading "no scan", and a
/// "last 12 builds" window reached back only three commits.
///
/// The history unit is therefore the commit: all of a commit's builds
/// grouped, dated by when the commit was first ingested, and windowed by
/// TIME — "the last 90 days" — rather than by a row count whose meaning
/// depends on how many flavors a project happens to post (Scott, 2026-12-08:
/// every trend uses a time window).
///
/// Canonical only (main/master, no pull-request ref), the same definition the
/// hub and the gate use (TFND-244): a history that mixed PR builds into main's
/// would show movement nobody shipped.
/// </summary>
public static class CommitHistory
{
    /// <summary>Default window for history tables and trends.</summary>
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromDays(90);

    /// <summary>
    /// Safety bound on rows, not the window: a project that commits a hundred
    /// times a day must not make a history page unbounded. Generous enough
    /// that a normal 90 days is never truncated silently — callers report
    /// <see cref="CommitWindow.Truncated"/>.
    /// </summary>
    public const int MaxCommits = 200;

    /// <summary>A commit and every canonical build ingested for it.</summary>
    /// <param name="CommitSha">Full commit sha.</param>
    /// <param name="BuiltAt">When the commit was first ingested (its earliest build).</param>
    /// <param name="ComponentVersionIds">All of the commit's builds, any flavor.</param>
    public sealed record CommitBuilds(string CommitSha, DateTimeOffset BuiltAt, IReadOnlyList<Guid> ComponentVersionIds);

    /// <summary>The commits in a window, newest first, and whether the window held more than were returned.</summary>
    public sealed record CommitWindow(IReadOnlyList<CommitBuilds> Commits, DateTimeOffset Since, bool Truncated)
    {
        public IReadOnlyList<Guid> AllComponentVersionIds => Commits.SelectMany(c => c.ComponentVersionIds).ToArray();
    }

    public static bool IsCanonical(string? branch, string? pullRequestRef) =>
        pullRequestRef == null && (branch == null || branch == "main" || branch == "master");

    internal static IQueryable<Domain.Entities.ComponentVersion> Canonical(FindingsDbContext db, Guid projectId) =>
        db.ComponentVersions.AsNoTracking()
            .Where(cv => cv.ProjectId == projectId && cv.CommitSha != null
                && cv.PullRequestRef == null
                && (cv.BranchName == null || cv.BranchName == "main" || cv.BranchName == "master"));

    /// <summary>
    /// The canonical builds of every canonical commit that has EVIDENCE (TFND-299): a commit is in
    /// the history when at least one of its builds counts (<see cref="Domain.Entities.EvidencedBuilds"/>),
    /// and is then read as all of its builds. A commit that only ever received telemetry — LLM scan
    /// usage — is not a build, so it is not a row in any history, a point on any trend, or a day on
    /// the activity heatmap.
    /// </summary>
    internal static IQueryable<Domain.Entities.ComponentVersion> CanonicalWithEvidence(FindingsDbContext db, Guid projectId)
    {
        var canonical = Canonical(db, projectId);
        var evidenced = canonical.Evidenced().Select(cv => cv.CommitSha);
        return canonical.Where(cv => evidenced.Contains(cv.CommitSha));
    }

    /// <summary>
    /// <see cref="CanonicalCommitsAsync"/> for many projects in ONE query (TFND-304), without the
    /// per-commit build ids (the portfolio plots scores, not coverage). Same definition of a
    /// canonical commit with evidence, same dating by first ingest, same window, the same
    /// <see cref="MaxCommits"/> bound applied per project. Projects with no commit in the window
    /// are absent from the result.
    /// </summary>
    public static async Task<IReadOnlyDictionary<Guid, (IReadOnlyList<(string CommitSha, DateTimeOffset BuiltAt)> Commits, bool Truncated)>>
        CanonicalCommitHeadsAsync(FindingsDbContext db, IReadOnlyCollection<Guid> projectIds, DateTimeOffset since, CancellationToken ct = default)
    {
        var ids = projectIds.ToArray();
        var canonical = db.ComponentVersions.AsNoTracking()
            .Where(cv => ids.Contains(cv.ProjectId) && cv.CommitSha != null
                && cv.PullRequestRef == null
                && (cv.BranchName == null || cv.BranchName == "main" || cv.BranchName == "master"));
        // Evidence per (project, commit) — a sha is only unique within a project.
        var evidenced = canonical.Evidenced();
        var heads = await canonical
            .Where(cv => evidenced.Any(e => e.ProjectId == cv.ProjectId && e.CommitSha == cv.CommitSha))
            .GroupBy(cv => new { cv.ProjectId, Sha = cv.CommitSha! })
            .Select(g => new { g.Key.ProjectId, g.Key.Sha, BuiltAt = g.Min(cv => cv.CreatedAt) })
            .Where(x => x.BuiltAt >= since)
            .ToListAsync(ct);

        return heads
            .GroupBy(h => h.ProjectId)
            .ToDictionary(g => g.Key, g =>
            {
                var newest = g.OrderByDescending(h => h.BuiltAt).ToList();
                return ((IReadOnlyList<(string, DateTimeOffset)>)newest.Take(MaxCommits).Select(h => (h.Sha, h.BuiltAt)).ToArray(),
                        newest.Count > MaxCommits);
            });
    }

    /// <summary>
    /// When each canonical commit since <paramref name="since"/> was first
    /// ingested, plus the project's first canonical ingest ever — the inputs to
    /// the hub's activity heatmap (TFND-268). Times only and uncapped: a year of
    /// timestamps is small, and <see cref="MaxCommits"/> would silently flatten
    /// the busiest project's grid.
    /// </summary>
    public static async Task<(IReadOnlyList<DateTimeOffset> FirstIngested, DateTimeOffset? FirstEver)> CanonicalCommitTimesAsync(
        FindingsDbContext db, Guid projectId, DateTimeOffset since, CancellationToken ct = default)
    {
        var heads = CanonicalWithEvidence(db, projectId)
            .GroupBy(cv => cv.CommitSha!)
            .Select(g => g.Min(cv => cv.CreatedAt));

        var times = await heads.Where(t => t >= since).ToListAsync(ct);
        var first = await heads.Select(t => (DateTimeOffset?)t).MinAsync(ct);
        return (times, first);
    }

    /// <summary>
    /// Canonical commits ingested since <paramref name="since"/> (default: now − <see cref="DefaultWindow"/>),
    /// newest first.
    /// </summary>
    public static async Task<CommitWindow> CanonicalCommitsAsync(
        FindingsDbContext db, Guid projectId, DateTimeOffset? since = null, CancellationToken ct = default)
    {
        var from = since ?? DateTimeOffset.UtcNow - DefaultWindow;

        var canonical = CanonicalWithEvidence(db, projectId);

        // Grouped BEFORE the window is applied: a commit is dated by its first
        // ingest, so one first ingested before the window and given another
        // flavor inside it stays outside — the window is about when code
        // arrived (daily rescans are TFND-272's concern).
        var heads = await canonical
            .GroupBy(cv => cv.CommitSha!)
            .Select(g => new { Sha = g.Key, BuiltAt = g.Min(cv => cv.CreatedAt) })
            .Where(x => x.BuiltAt >= from)
            .OrderByDescending(x => x.BuiltAt)
            .Take(MaxCommits + 1)
            .ToListAsync(ct);

        var truncated = heads.Count > MaxCommits;
        if (truncated) heads = heads.Take(MaxCommits).ToList();
        if (heads.Count == 0) return new CommitWindow([], from, false);

        var shas = heads.Select(h => h.Sha).ToArray();
        var ids = (await canonical
                .Where(cv => shas.Contains(cv.CommitSha!))
                .Select(cv => new { cv.Id, cv.CommitSha, cv.CreatedAt })
                .ToListAsync(ct))
            .GroupBy(r => r.CommitSha!)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<Guid>)g.OrderBy(r => r.CreatedAt).Select(r => r.Id).ToArray());

        var commits = heads.Select(h => new CommitBuilds(h.Sha, h.BuiltAt, ids[h.Sha])).ToList();
        return new CommitWindow(commits, from, truncated);
    }
}
