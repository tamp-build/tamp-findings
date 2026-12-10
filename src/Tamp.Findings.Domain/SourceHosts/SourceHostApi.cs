namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// Where findings WRITES to a source host (TFND-308): the host's API root. Pure; nothing here makes a
/// request.
///
/// Kind-agnostic on purpose. Phase 2 uses it for GitHub check runs — github.com and GitHub Enterprise
/// Server — and phase 3 (TFND-309) reuses the same field for the other kinds' commit-status APIs, so a
/// host has one API address whatever writes to it. It is never used to READ anything (ADR 0020 §1):
/// the only outbound call a host can cause is a status written back.
/// </summary>
public static class SourceHostApi
{
    /// <summary>github.com's REST API. Fixed: the built-in host's address is ours, not the operator's.</summary>
    public const string GitHubComApiBase = "https://api.github.com/";

    /// <summary>
    /// The API root a new host of <paramref name="kind"/> starts with, or null when the kind has nothing
    /// that writes to it yet. GitHub Enterprise Server serves its REST API under <c>/api/v3</c> on the
    /// same address as its web UI — GitHub's documented shape — so the default is derived and the
    /// operator only edits it for an unusual proxy.
    /// </summary>
    public static string? DefaultFor(SourceHostKind kind, string webBaseUrl) => kind switch
    {
        SourceHostKind.GitHub => GitHubComApiBase,
        SourceHostKind.GitHubEnterprise => $"{webBaseUrl.TrimEnd('/')}/api/v3/",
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
    /// An absolute request URI under <paramref name="apiBase"/>. <paramref name="relative"/> never starts
    /// with a slash: a leading slash would resolve from the ORIGIN and silently drop an Enterprise
    /// Server's <c>/api/v3</c>.
    /// </summary>
    public static Uri Resolve(string apiBase, string relative) =>
        new(new Uri(apiBase.EndsWith('/') ? apiBase : apiBase + "/", UriKind.Absolute), relative.TrimStart('/'));
}
