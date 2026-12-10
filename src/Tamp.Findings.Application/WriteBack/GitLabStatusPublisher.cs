using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// GitLab: "Set commit pipeline status" (TFND-309).
///
/// <code>
/// POST {api}projects/{url-encoded full path}/statuses/{sha}        api = {web}/api/v4/ by default
/// PRIVATE-TOKEN: {token}
/// {"state":"success","name":"tamp.findings","description":"…","target_url":"…"}
/// </code>
///
/// Verified 2026-12-10 against docs.gitlab.com/api/commits/ ("Set commit pipeline status"): POST
/// <c>/projects/:id/statuses/:sha</c>; <c>id</c> is "the ID or URL-encoded path of the project" — the
/// namespaced-path rule on docs.gitlab.com/api/rest/ turns every <c>/</c> into <c>%2F</c>, which is how a
/// project in nested subgroups is addressed without a lookup; <c>state</c> one of <c>pending, running,
/// success, failed, canceled, skipped</c>; <c>name</c> or <c>context</c> (default <c>default</c>);
/// <c>description</c> and <c>target_url</c> at most 255 characters. The REST page accepts parameters as a
/// JSON body as well as a query string. Authentication (docs.gitlab.com/api/rest/authentication/):
/// "Pass the token using the PRIVATE-TOKEN header (recommended)". Scope: <c>api</c> — the only scope with
/// write access to the API (docs.gitlab.com/security/tokens/access_token_scopes/; <c>write_repository</c>
/// "does not support API authentication"); role: Developer, the lowest that may "Create commit status"
/// (docs.gitlab.com/user/permissions/).
///
/// No <c>ref</c> is sent. GitLab finds the commit's pipeline, or creates an <c>external</c> one, from the
/// sha alone, and a branch name from the build is not always the ref GitLab knows the commit by (a merge
/// request's head is not a branch). Verdicts: GitLab has no "error"; <see cref="StatusVerdict.Unmeasured"/> is
/// <c>failed</c>, because <c>skipped</c> and <c>canceled</c> can count as passing under "Pipelines must
/// succeed" and a gate that could not be answered must not let a merge through.
/// </summary>
internal sealed class GitLabStatusPublisher : ICommitStatusPublisher
{
    /// <summary>GitLab's documented limit for <c>target_url</c>.</summary>
    internal const int MaxTargetUrl = 255;

    public SourceHostKind Kind => SourceHostKind.GitLab;

    public string State(StatusVerdict verdict) => verdict == StatusVerdict.Success ? "success" : "failed";

    public HttpRequestMessage CreateRequest(CommitStatusTarget target, CommitStatusPayload status)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, SourceHostApi.Resolve(target.ApiBaseUrl,
            $"projects/{CommitStatusPublishers.Esc(target.RepoPath)}/statuses/{CommitStatusPublishers.Esc(target.CommitSha)}"))
        {
            Content = CommitStatusPublishers.Json(
                ("state", State(status.Verdict)),
                ("name", status.Name),
                ("description", status.Description),
                // A link GitLab would refuse costs the whole status; the status without it still blocks
                // or clears the merge, so the link is the part to drop.
                ("target_url", status.TargetUrl is { Length: <= MaxTargetUrl } url ? url : null)),
        };
        request.Headers.Add("PRIVATE-TOKEN", target.Token);
        CommitStatusPublishers.Common(request);
        return request;
    }
}
