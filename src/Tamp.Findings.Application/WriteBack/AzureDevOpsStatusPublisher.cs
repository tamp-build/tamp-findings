using System.Net.Http.Headers;
using System.Text;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// Azure DevOps Services and Azure DevOps Server: Git "Statuses - Create" (TFND-309).
///
/// <code>
/// POST {api}{collection}/{project}/_apis/git/repositories/{repo}/commits/{sha}/statuses?api-version=6.0
///      api = {web}/ by default: https://dev.azure.com/ or https://server/tfs/
/// Authorization: Basic base64(":" + token)
/// {"state":"succeeded","description":"…","targetUrl":"…","context":{"name":"tamp.findings"}}
/// </code>
///
/// Verified 2026-12-10 against learn.microsoft.com/en-us/rest/api/azure/devops/git/statuses/create, in its
/// Server views (<c>?view=azure-devops-server-rest-6.0</c> and <c>-7.0</c>): POST
/// <c>https://{instance}/{collection}/{project}/_apis/git/repositories/{repositoryId}/commits/{commitId}/statuses</c>;
/// body <c>state</c>, <c>description</c>, <c>targetUrl</c>, <c>context</c> {<c>name</c> — "cannot be null or
/// empty", <c>genre</c> — "can be empty"}; <c>GitStatusState</c> = <c>notSet, pending, succeeded, failed, error,
/// notApplicable</c>; scope <c>vso.code_status</c>, "Code (status)": "read and write commit and pull-request
/// status" (…/integrate/get-started/authentication/oauth). PAT authentication is HTTP Basic over
/// <c>":{PAT}"</c> with an empty user name (…/organizations/accounts/use-personal-access-tokens-to-authenticate).
///
/// <b>api-version 6.0</b>, the oldest version that page exists for on a Server: per the REST versions table
/// (learn.microsoft.com/en-us/rest/api/azure/devops/) a version works on the Server listed and every newer
/// one, so 6.0 covers Azure DevOps Server 2020, 2022 and Services alike.
///
/// <b>The repository is addressed by NAME.</b> The Statuses page calls the segment "ID of the repository";
/// Commits - Get, on the same route, documents it as "the id or friendly name of the repository. To use the
/// friendly name, projectId must also be specified" — which this URL always does. Resolving the GUID first
/// would be a read from the server, and findings never reads from source control (ADR 0020 §1). Not yet
/// exercised against a live server: none was available.
///
/// A two-segment repository path (<c>{collection}/{repo}</c>, the form AzureDevOpsLinks accepts for a
/// repository named after its project) addresses project <c>{repo}</c>.
///
/// <c>context.genre</c> is left out, so a branch policy's "status to check" is just the status name the
/// operator configured. Verdicts: <see cref="StatusVerdict.Unmeasured"/> is <c>error</c>.
/// </summary>
internal sealed class AzureDevOpsStatusPublisher : ICommitStatusPublisher
{
    internal const string ApiVersion = "6.0";

    public SourceHostKind Kind => SourceHostKind.AzureDevOps;

    public string State(StatusVerdict verdict) => verdict switch
    {
        StatusVerdict.Success => "succeeded",
        StatusVerdict.Failure => "failed",
        _ => "error",
    };

    public HttpRequestMessage CreateRequest(CommitStatusTarget target, CommitStatusPayload status)
    {
        var parts = target.RepoPath.Split('/');
        var (collection, project, repo) = parts.Length == 3 ? (parts[0], parts[1], parts[2]) : (parts[0], parts[1], parts[1]);
        var e = (Func<string, string>)CommitStatusPublishers.Esc;

        var request = new HttpRequestMessage(HttpMethod.Post, SourceHostApi.Resolve(target.ApiBaseUrl,
            $"{e(collection)}/{e(project)}/_apis/git/repositories/{e(repo)}/commits/{e(target.CommitSha)}/statuses?api-version={ApiVersion}"))
        {
            Content = CommitStatusPublishers.Json(
                ("state", State(status.Verdict)),
                ("description", status.Description),
                ("targetUrl", status.TargetUrl),
                ("context", new Dictionary<string, string> { ["name"] = status.Name })),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(":" + target.Token)));
        CommitStatusPublishers.Common(request);
        return request;
    }
}
