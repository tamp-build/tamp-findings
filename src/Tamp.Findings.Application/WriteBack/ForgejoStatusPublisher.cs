using System.Net.Http.Headers;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// Forgejo and Gitea: "Create a commit status" (TFND-309).
///
/// <code>
/// POST {api}repos/{owner}/{repo}/statuses/{sha}        api = {web}/api/v1/ by default
/// Authorization: token {token}
/// {"state":"success","target_url":"…","description":"…","context":"tamp.findings"}
/// </code>
///
/// Verified 2026-12-10 against:
/// <list type="bullet">
/// <item>the swagger document served by the lab's own Forgejo, 15.0.11 (<c>http://git.home.local/swagger.v1.json</c>,
/// read-only GET): operation <c>repoCreateStatus</c>, POST <c>/repos/{owner}/{repo}/statuses/{sha}</c>, body
/// <c>CreateStatusOption</c> = <c>context</c>, <c>description</c>, <c>state</c>, <c>target_url</c>, answering 201;
/// <c>CommitStatusState</c> "can be pending, success, error, failure and warning"; the
/// <c>AuthorizationHeaderToken</c> scheme, "API tokens must be prepended with token followed by a space".</item>
/// <item>Gitea's reference for the same operation (docs.gitea.com/api/1.22/operations/repo-create-status) and
/// its API usage page (docs.gitea.com/development/api-usage) for <c>Authorization: token</c>.</item>
/// <item>Forgejo's API usage page (forgejo.org/docs/latest/user/api-usage/), which accepts <c>token</c> and
/// <c>Bearer</c>, and its token-scope page (forgejo.org/docs/latest/user/authentication/token-scope/): the
/// route is under <c>/repos/*</c>, so it needs <c>write:repository</c>.</item>
/// </list>
///
/// Verdicts: <see cref="StatusVerdict.Unmeasured"/> is <c>error</c>, the vendor's own word for "the check
/// itself could not complete", which a required status check treats as not passing, exactly as
/// <c>failure</c>. A status with the same context replaces the previous one on the commit.
/// </summary>
internal sealed class ForgejoStatusPublisher : ICommitStatusPublisher
{
    public SourceHostKind Kind => SourceHostKind.Forgejo;

    public string State(StatusVerdict verdict) => verdict switch
    {
        StatusVerdict.Success => "success",
        StatusVerdict.Failure => "failure",
        _ => "error",
    };

    public HttpRequestMessage CreateRequest(CommitStatusTarget target, CommitStatusPayload status)
    {
        // owner/name, exactly: ForgejoLinks.IsValidRepoPath has already held it to two segments.
        var parts = target.RepoPath.Split('/');
        var request = new HttpRequestMessage(HttpMethod.Post, SourceHostApi.Resolve(target.ApiBaseUrl,
            $"repos/{CommitStatusPublishers.Esc(parts[0])}/{CommitStatusPublishers.Esc(parts[1])}/statuses/{CommitStatusPublishers.Esc(target.CommitSha)}"))
        {
            Content = CommitStatusPublishers.Json(
                ("state", State(status.Verdict)),
                ("target_url", status.TargetUrl),
                ("description", status.Description),
                ("context", status.Name)),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("token", target.Token);
        CommitStatusPublishers.Common(request);
        return request;
    }
}
