namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// Where findings WRITES to a source host (TFND-308): the host's API root. Pure; nothing here makes a
/// request.
///
/// Kind-agnostic on purpose. Phase 2 uses it for GitHub check runs — github.com and GitHub Enterprise
/// Server — and phase 3 (TFND-309) reuses the same field for the commit-status APIs of Forgejo, GitLab,
/// Azure DevOps and Bitbucket Data Center, so a host has one API address whatever writes to it. It is never used to READ anything (ADR 0020 §1):
/// the only outbound call a host can cause is a status written back.
/// </summary>
public static class SourceHostApi
{
    /// <summary>github.com's REST API. Fixed: the built-in host's address is ours, not the operator's.</summary>
    public const string GitHubComApiBase = "https://api.github.com/";

    /// <summary>
    /// The API root a new host of <paramref name="kind"/> starts with, or null when the kind has nothing
    /// that writes to it (Generic). Each is the vendor's documented REST root on the same address as the
    /// web UI, so the default is derived and the operator only edits it for an unusual proxy:
    /// <list type="bullet">
    /// <item>GitHub Enterprise Server: <c>{web}/api/v3/</c> (TFND-308).</item>
    /// <item>Forgejo / Gitea: <c>{web}/api/v1/</c> — the base the swagger document served by the lab's own
    /// Forgejo (15.0.11) declares, and Gitea's documented <c>/api/v1</c> (TFND-309).</item>
    /// <item>GitLab: <c>{web}/api/v4/</c> (docs.gitlab.com/api/rest/).</item>
    /// <item>Azure DevOps: <c>{web}/</c> itself. Its REST paths start with the collection, which is the
    /// first segment of the repository path (<c>{collection}/{project}/_apis/…</c>), so the API root IS the
    /// server root: <c>https://dev.azure.com/</c>, or <c>https://server/tfs/</c> on Azure DevOps Server.</item>
    /// <item>Bitbucket Data Center: <c>{web}/rest/</c>; the publisher appends <c>api/latest/…</c>.</item>
    /// </list>
    /// </summary>
    public static string? DefaultFor(SourceHostKind kind, string webBaseUrl) => kind switch
    {
        SourceHostKind.GitHub => GitHubComApiBase,
        SourceHostKind.GitHubEnterprise => $"{webBaseUrl.TrimEnd('/')}/api/v3/",
        SourceHostKind.Forgejo => $"{webBaseUrl.TrimEnd('/')}/api/v1/",
        SourceHostKind.GitLab => $"{webBaseUrl.TrimEnd('/')}/api/v4/",
        SourceHostKind.AzureDevOps => $"{webBaseUrl.TrimEnd('/')}/",
        SourceHostKind.BitbucketDataCenter => $"{webBaseUrl.TrimEnd('/')}/rest/",
        _ => null,
    };

    /// <summary>
    /// An API root as it is stored: the web-address rules (absolute http(s), no user info, query or
    /// fragment) plus exactly one trailing slash, because every call is a path RELATIVE to it and
    /// <see cref="Uri"/> drops the last segment of a base without one — <c>…/api/v3</c> + <c>repos/x</c>
    /// is <c>…/api/repos/x</c>, a 404 that looks like a missing installation.
    /// </summary>
    public static string? Normalize(string? input, out string normalized)
    {
        normalized = "";
        if (SourceHostUrl.NormalizeBase(input, out var trimmed, "API address") is { } error) return error;
        normalized = trimmed + "/";
        return null;
    }

    /// <summary>
    /// The kinds a GitHub App writes check runs to. The App JWT and installation-token flow is the same
    /// on github.com and on an Enterprise Server; only the API root differs.
    /// </summary>
    public static bool PublishesGitHubChecks(SourceHostKind kind) =>
        kind is SourceHostKind.GitHub or SourceHostKind.GitHubEnterprise;

    /// <summary>
    /// The kinds that take a plain commit STATUS (TFND-309): state, name, one line and a link, posted with
    /// a token the operator issued on that server. The GitHub kinds keep their richer check run, and
    /// Generic has no API findings knows how to speak. These four, and only these, hold a status token.
    /// </summary>
    public static bool PublishesCommitStatus(SourceHostKind kind) =>
        kind is SourceHostKind.Forgejo or SourceHostKind.GitLab
            or SourceHostKind.AzureDevOps or SourceHostKind.BitbucketDataCenter;

    /// <summary>True when something on this instance can write a status to a host of this kind.</summary>
    public static bool PublishesStatus(SourceHostKind kind) =>
        PublishesGitHubChecks(kind) || PublishesCommitStatus(kind);

    /// <summary>
    /// An absolute request URI under <paramref name="apiBase"/>. <paramref name="relative"/> never starts
    /// with a slash: a leading slash would resolve from the ORIGIN and silently drop an Enterprise
    /// Server's <c>/api/v3</c>.
    /// </summary>
    public static Uri Resolve(string apiBase, string relative) =>
        new(new Uri(apiBase.EndsWith('/') ? apiBase : apiBase + "/", UriKind.Absolute), relative.TrimStart('/'));
}
