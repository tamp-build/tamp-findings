using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.GitHub;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// Which write-back a build gets (TFND-309): a GitHub check run, or another kind's commit status, decided
/// by the kind of host the project's repository is on. What the out-of-band check queue calls, so ingest
/// still never waits on any git server.
///
/// Everything that is not a commit-status kind goes to <see cref="GitHubCheckPublisher"/> exactly as it
/// did before TFND-309 — an unmapped project, a Generic host and github.com included — so the GitHub
/// path, its skip reasons and its byte-identical requests are untouched.
/// </summary>
public sealed class StatusPublishDispatcher(FindingsDbContext db, GitHubCheckPublisher checks, CommitStatusService statuses)
{
    public async Task<PublishOutcome> PublishAsync(Guid projectId, string commitSha, CancellationToken ct = default)
    {
        var kind = await db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId && p.SourceHost != null)
            .Select(p => (SourceHostKind?)p.SourceHost!.Kind)
            .SingleOrDefaultAsync(ct);

        return kind is { } k && SourceHostApi.PublishesCommitStatus(k)
            ? await statuses.PublishAsync(projectId, commitSha, ct)
            : await checks.PublishAsync(projectId, commitSha, ct);
    }
}
