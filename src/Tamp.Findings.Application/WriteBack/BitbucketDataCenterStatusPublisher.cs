using System.Net.Http.Headers;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// Bitbucket Data Center (Bitbucket Server): "Store a build status" (TFND-309).
///
/// <code>
/// POST {api}api/latest/projects/{KEY}/repos/{slug}/commits/{sha}/builds        api = {web}/rest/ by default
/// Authorization: Bearer {token}
/// {"key":"tamp.findings","state":"SUCCESSFUL","url":"…","name":"tamp.findings","description":"…"}
/// </code>
///
/// Verified 2026-12-10 against Atlassian's published OpenAPI document for Bitbucket Data Center 9.6
/// (dac-static.atlassian.com/server/bitbucket/9.6.swagger.v3.json — the rendered reference pages under
/// developer.atlassian.com/server/bitbucket/rest/ are built from it): operation <c>add</c>, POST
/// <c>/api/latest/projects/{projectKey}/repos/{repositorySlug}/commits/{commitId}/builds</c>, answering 204;
/// body <c>RestBuildStatusSetRequest</c> with <c>key</c>, <c>state</c> and <c>url</c> required, <c>key</c> and
/// <c>name</c> at most 255 characters and <c>url</c> at most 450; <c>state</c> one of <c>CANCELLED, FAILED,
/// INPROGRESS, SUCCESSFUL, UNKNOWN</c>; "The authenticated user must have REPO_READ permission for the
/// repository that this build status is for". Bearer authentication for HTTP access tokens:
/// confluence.atlassian.com/bitbucketserver/http-access-tokens-939515499.html. The repository-scoped route
/// rather than the legacy <c>/rest/build-status/1.0/commits/{sha}</c>, because a token scoped to one
/// repository is checked against THAT repository; the same how-to
/// (developer.atlassian.com/server/bitbucket/how-tos/updating-build-status-for-commits/) notes the server
/// keeps one result per key per commit, so a re-ingest replaces the status rather than adding one.
///
/// A personal repository's path (<c>~user/slug</c>) is its own project key, <c>~user</c>, unescaped (<c>~</c>
/// is an unreserved character).
///
/// Verdicts: <see cref="StatusVerdict.Unmeasured"/> is <c>FAILED</c>, not <c>UNKNOWN</c>. UNKNOWN is newer
/// than the merge checks many servers run, and a state a merge check might not count as failing is exactly
/// the false pass the four-valued gates exist to prevent; the description still says "could not be
/// answered".
/// </summary>
internal sealed class BitbucketDataCenterStatusPublisher : ICommitStatusPublisher
{
    /// <summary>The documented limit on <c>url</c>.</summary>
    internal const int MaxUrl = 450;

    public SourceHostKind Kind => SourceHostKind.BitbucketDataCenter;

    public string State(StatusVerdict verdict) => verdict == StatusVerdict.Success ? "SUCCESSFUL" : "FAILED";

    /// <summary>
    /// <c>url</c> is required (400 "build status url was blank or longer than 450 characters"), so a
    /// status without a link is not sent at all — a request that cannot succeed is not worth a token.
    /// </summary>
    public string? CannotSend(CommitStatusPayload status) => status.TargetUrl switch
    {
        null or "" => "Bitbucket Data Center requires a link on every build status, and this instance does not know its own address. Set the instance URL under System > Instance settings.",
        { Length: > MaxUrl } => $"Bitbucket Data Center refuses a build-status link longer than {MaxUrl} characters, and this build's link is {status.TargetUrl.Length}.",
        _ => null,
    };

    public HttpRequestMessage CreateRequest(CommitStatusTarget target, CommitStatusPayload status)
    {
        // KEY/slug or ~user/slug: BitbucketDataCenterLinks.IsValidRepoPath has held it to two segments.
        var parts = target.RepoPath.Split('/');
        var request = new HttpRequestMessage(HttpMethod.Post, SourceHostApi.Resolve(target.ApiBaseUrl,
            $"api/latest/projects/{CommitStatusPublishers.Esc(parts[0])}/repos/{CommitStatusPublishers.Esc(parts[1])}/commits/{CommitStatusPublishers.Esc(target.CommitSha)}/builds"))
        {
            Content = CommitStatusPublishers.Json(
                ("key", status.Name),
                ("state", State(status.Verdict)),
                ("url", status.TargetUrl),
                ("name", status.Name),
                ("description", status.Description)),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", target.Token);
        CommitStatusPublishers.Common(request);
        return request;
    }
}
