namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// What a link builder needs to know about a registered host (TFND-307): a snapshot, not the entity,
/// so the builders stay pure functions of their arguments and the query layer projects only these
/// columns.
/// </summary>
/// <param name="WebBaseUrl">The host's browser root, normalised by <see cref="SourceHostUrl.NormalizeBase"/>:
/// absolute http(s), no trailing slash, no query. May carry a path (<c>https://server/tfs</c>).</param>
/// <param name="RunnerRoots">Absolute path prefixes stripped from scanner paths (<see cref="RunnerRoots"/>).</param>
/// <param name="FileTemplate">Generic kind only: the file-at-commit URL template.</param>
/// <param name="CommitTemplate">Generic kind only: the commit URL template.</param>
/// <param name="CompareTemplate">Generic kind only: the compare URL template.</param>
public sealed record SourceHostSettings(
    SourceHostKind Kind, string WebBaseUrl, IReadOnlyList<string> RunnerRoots,
    string? FileTemplate = null, string? CommitTemplate = null, string? CompareTemplate = null);

/// <summary>
/// Browser links into one kind of source-control server (TFND-307). One implementation per
/// <see cref="SourceHostKind"/>, from <see cref="SourceHostLinks.For"/>.
///
/// Every method is a pure function. Callers have already checked that the sha and path are present and
/// that the path is repo-relative (<see cref="SourceRepository"/> does); a builder only spells the URL.
///
/// <para><b>Each format below was checked before it was relied on</b> (TFND-307 asked for this because the
/// plan's table was written from memory). How each was checked is recorded on the implementation, and
/// the table-driven tests in Tamp.Findings.Domain.Tests pin every one.</para>
/// </summary>
public interface ISourceHostLinks
{
    SourceHostKind Kind { get; }

    /// <summary>True when <paramref name="repoPath"/> has the shape this kind addresses.</summary>
    bool IsValidRepoPath(string repoPath);

    /// <summary>The repository's home page.</summary>
    string Repository(SourceHostSettings host, string repoPath);

    /// <summary>
    /// The file at a commit, with <paramref name="line"/>..<paramref name="endLine"/> marked. A line
    /// below 1 means "no line": the link opens the file. Null when this host cannot spell it.
    /// </summary>
    string? File(SourceHostSettings host, string repoPath, string sha, string relativePath, int line, int endLine);

    /// <summary>One commit. Null when this host cannot spell it.</summary>
    string? Commit(SourceHostSettings host, string repoPath, string sha);

    /// <summary>The changes from <paramref name="from"/> to <paramref name="to"/>. Null when this host cannot spell it.</summary>
    string? Compare(SourceHostSettings host, string repoPath, string from, string to);

    /// <summary>
    /// The repository path a pasted browser URL names, given the URL's path segments AFTER the host's
    /// base (already split on '/', unescaped, empty segments removed). Null when they do not name a
    /// repository of this kind. Anything after the repository (a branch, a file, a query) is ignored.
    /// </summary>
    string? RepoPathFromUrl(IReadOnlyList<string> segments);
}

public static class SourceHostLinks
{
    private static readonly Dictionary<SourceHostKind, ISourceHostLinks> ByKind = new ISourceHostLinks[]
    {
        new GitHubLinks(SourceHostKind.GitHub),
        new GitHubLinks(SourceHostKind.GitHubEnterprise),
        new ForgejoLinks(),
        new GitLabLinks(),
        new AzureDevOpsLinks(),
        new BitbucketDataCenterLinks(),
        new GenericLinks(),
    }.ToDictionary(l => l.Kind);

    public static ISourceHostLinks For(SourceHostKind kind) => ByKind[kind];

    // ---- shared spelling --------------------------------------------------------------------

    /// <summary>One value as one URL component: every reserved character escaped.</summary>
    internal static string Esc(string value) => Uri.EscapeDataString(value);

    /// <summary>A slash-separated path, each segment escaped and the slashes kept.</summary>
    internal static string EscPath(string path) => string.Join('/', path.Split('/').Select(Uri.EscapeDataString));

    internal static string[] Segments(string repoPath) => repoPath.Split('/');

    internal static bool AllNonBlank(string[] parts) => parts.All(p => !string.IsNullOrWhiteSpace(p));

    /// <summary>"repo.git" → "repo": a clone URL pasted in place of the browser URL.</summary>
    internal static string StripGit(string segment) =>
        segment.EndsWith(".git", StringComparison.OrdinalIgnoreCase) && segment.Length > 4 ? segment[..^4] : segment;

    /// <summary>GitHub's and Forgejo's line fragment: <c>#L10</c>, <c>#L10-L20</c>.</summary>
    internal static string LAnchor(int line, int endLine) =>
        line < 1 ? "" : endLine > line ? $"#L{line}-L{endLine}" : $"#L{line}";
}

/// <summary>
/// github.com and GitHub Enterprise Server: <c>{base}/{owner}/{repo}/blob/{sha}/{path}#L10-L20</c>,
/// <c>/commit/{sha}</c>, <c>/compare/{from}...{to}</c>.
///
/// Verified: the github.com spelling is exactly what findings emitted before TFND-307 (the
/// byte-identity tests compare against the old function); the routes were also checked with GETs
/// against a public github.com repository (blob and compare pages answer 200), and docs.github.com
/// ("Getting permanent links to files", "Comparing commits") documents blob-at-commit and
/// <c>/compare</c>. Enterprise Server serves the same web routes under its own hostname; that half is
/// from GitHub's Enterprise Server copy of the same documentation, not from a live server — no
/// Enterprise Server was available to test against.
/// </summary>
internal sealed class GitHubLinks(SourceHostKind kind) : ISourceHostLinks
{
    public SourceHostKind Kind => kind;

    // "owner/name", exactly: anything else is a 404 at GitHub, and for github.com a check run posted
    // to the wrong path (TFND-23's rule, kept).
    public bool IsValidRepoPath(string repoPath) =>
        SourceHostLinks.Segments(repoPath) is { Length: 2 } parts && SourceHostLinks.AllNonBlank(parts);

    public string Repository(SourceHostSettings host, string repoPath) =>
        $"{host.WebBaseUrl}/{SourceHostLinks.EscPath(repoPath)}";

    public string? File(SourceHostSettings host, string repoPath, string sha, string relativePath, int line, int endLine) =>
        $"{Repository(host, repoPath)}/blob/{SourceHostLinks.Esc(sha)}/{SourceHostLinks.EscPath(relativePath)}{SourceHostLinks.LAnchor(line, endLine)}";

    public string? Commit(SourceHostSettings host, string repoPath, string sha) =>
        $"{Repository(host, repoPath)}/commit/{SourceHostLinks.Esc(sha)}";

    public string? Compare(SourceHostSettings host, string repoPath, string from, string to) =>
        $"{Repository(host, repoPath)}/compare/{SourceHostLinks.Esc(from)}...{SourceHostLinks.Esc(to)}";

    public string? RepoPathFromUrl(IReadOnlyList<string> segments) =>
        segments.Count >= 2 ? $"{segments[0]}/{SourceHostLinks.StripGit(segments[1])}" : null;
}

/// <summary>
/// Forgejo and Gitea: <c>{base}/{owner}/{repo}/src/commit/{sha}/{path}#L10-L20</c>,
/// <c>/commit/{sha}</c>, <c>/compare/{from}...{to}</c>.
///
/// Verified 2026-12-10 against code.forgejo.org (Forgejo 18.0-dev), because the lab server
/// (git.home.local, Forgejo 15.0.11) holds only private repositories: a file at a commit with
/// <c>#L10-L20</c> opened with exactly rows 10–20 marked active, and the commit and three-dot compare
/// pages answered 200 with the expected titles (a nonsense compare answered 404). The same routes are
/// what the GitLens Gitea provider emits. The lab server's version is older; these routes date from
/// Gitea and have not changed shape in that span, but a lab-server check is still owed once a
/// PocketParlour project is mapped.
/// </summary>
internal sealed class ForgejoLinks : ISourceHostLinks
{
    public SourceHostKind Kind => SourceHostKind.Forgejo;

    // Forgejo has no nested organisations: always owner/name.
    public bool IsValidRepoPath(string repoPath) =>
        SourceHostLinks.Segments(repoPath) is { Length: 2 } parts && SourceHostLinks.AllNonBlank(parts);

    public string Repository(SourceHostSettings host, string repoPath) =>
        $"{host.WebBaseUrl}/{SourceHostLinks.EscPath(repoPath)}";

    public string? File(SourceHostSettings host, string repoPath, string sha, string relativePath, int line, int endLine) =>
        $"{Repository(host, repoPath)}/src/commit/{SourceHostLinks.Esc(sha)}/{SourceHostLinks.EscPath(relativePath)}{SourceHostLinks.LAnchor(line, endLine)}";

    public string? Commit(SourceHostSettings host, string repoPath, string sha) =>
        $"{Repository(host, repoPath)}/commit/{SourceHostLinks.Esc(sha)}";

    public string? Compare(SourceHostSettings host, string repoPath, string from, string to) =>
        $"{Repository(host, repoPath)}/compare/{SourceHostLinks.Esc(from)}...{SourceHostLinks.Esc(to)}";

    public string? RepoPathFromUrl(IReadOnlyList<string> segments) =>
        segments.Count >= 2 ? $"{segments[0]}/{SourceHostLinks.StripGit(segments[1])}" : null;
}

/// <summary>
/// GitLab: <c>{base}/{group}/{sub…}/{project}/-/blob/{sha}/{path}#L10-20</c> (note: no second "L"),
/// <c>/-/commit/{sha}</c>, <c>/-/compare/{from}...{to}</c>.
///
/// Verified 2026-12-10 on gitlab.com against a project two groups deep
/// (gitlab-org/quality/triage-ops): the blob link with <c>#L10-20</c> highlighted exactly lines 10–20,
/// and the commit and three-dot compare pages answered 200 with the expected titles. GitLab's own
/// markdown documentation shows the <c>#L27-30</c> range form.
/// </summary>
internal sealed class GitLabLinks : ISourceHostLinks
{
    public SourceHostKind Kind => SourceHostKind.GitLab;

    // At least namespace/project; subgroups add segments. "-" is GitLab's route separator and cannot be
    // a namespace or project name.
    public bool IsValidRepoPath(string repoPath) =>
        SourceHostLinks.Segments(repoPath) is { Length: >= 2 } parts && SourceHostLinks.AllNonBlank(parts)
        && !parts.Contains("-");

    public string Repository(SourceHostSettings host, string repoPath) =>
        $"{host.WebBaseUrl}/{SourceHostLinks.EscPath(repoPath)}";

    public string? File(SourceHostSettings host, string repoPath, string sha, string relativePath, int line, int endLine)
    {
        var anchor = line < 1 ? "" : endLine > line ? $"#L{line}-{endLine}" : $"#L{line}";
        return $"{Repository(host, repoPath)}/-/blob/{SourceHostLinks.Esc(sha)}/{SourceHostLinks.EscPath(relativePath)}{anchor}";
    }

    public string? Commit(SourceHostSettings host, string repoPath, string sha) =>
        $"{Repository(host, repoPath)}/-/commit/{SourceHostLinks.Esc(sha)}";

    public string? Compare(SourceHostSettings host, string repoPath, string from, string to) =>
        $"{Repository(host, repoPath)}/-/compare/{SourceHostLinks.Esc(from)}...{SourceHostLinks.Esc(to)}";

    // Everything up to the "/-/" route separator is the project path, however deep the subgroups go.
    public string? RepoPathFromUrl(IReadOnlyList<string> segments)
    {
        var end = segments.ToList().IndexOf("-");
        var project = (end < 0 ? segments : segments.Take(end)).ToArray();
        if (project.Length < 2) return null;
        project[^1] = SourceHostLinks.StripGit(project[^1]);
        return string.Join('/', project);
    }
}

/// <summary>
/// Azure DevOps Services and Server. The repository path is the URL's segments around <c>_git</c>:
/// <c>{collection}/{project}/{repo}</c> → <c>{base}/{collection}/{project}/_git/{repo}</c>. A
/// two-segment path (<c>{collection}/{repo}</c>, the form a repository named after its project is
/// often cloned by) is spelled back exactly as it was pasted, <c>{base}/{collection}/_git/{repo}</c>.
///
/// File: <c>{repoUrl}?path=/{path}&amp;version=GC{sha}&amp;line=10&amp;lineEnd=21&amp;lineStartColumn=1&amp;lineEndColumn=1&amp;lineStyle=plain&amp;_a=contents</c>;
/// commit <c>{repoUrl}/commit/{sha}</c>; compare
/// <c>{repoUrl}/branchCompare?baseVersion=GC{from}&amp;targetVersion=GC{to}</c>.
///
/// <b>NOT verified against a live server.</b> Microsoft's documentation describes these pages but
/// gives no URL forms, and every public dev.azure.com repository tried was disabled. The file and
/// commit forms are those the GitLens Azure DevOps provider emits (<c>version=GC{sha}</c>,
/// <c>line</c>/<c>lineEnd</c>, <c>/commit/{sha}</c>). The line range is spelled the way the web UI's
/// own line links are — a whole-line selection ending at column 1 of the line after — so lines
/// 10–20 are <c>line=10&amp;lineEnd=21</c>. The compare form is GitLens's <c>branchCompare</c> with
/// the commit (<c>GC</c>) version prefix in place of the branch (<c>GB</c>) one. An operator who
/// finds any of these wrong on their server can register the host as Generic with templates.
/// </summary>
internal sealed class AzureDevOpsLinks : ISourceHostLinks
{
    public SourceHostKind Kind => SourceHostKind.AzureDevOps;

    public bool IsValidRepoPath(string repoPath) =>
        SourceHostLinks.Segments(repoPath) is { Length: 2 or 3 } parts && SourceHostLinks.AllNonBlank(parts)
        && !parts.Contains("_git", StringComparer.OrdinalIgnoreCase);

    public string Repository(SourceHostSettings host, string repoPath)
    {
        var parts = SourceHostLinks.Segments(repoPath);
        var prefix = string.Join('/', parts[..^1].Select(SourceHostLinks.Esc));
        return $"{host.WebBaseUrl}/{prefix}/_git/{SourceHostLinks.Esc(parts[^1])}";
    }

    public string? File(SourceHostSettings host, string repoPath, string sha, string relativePath, int line, int endLine)
    {
        var lines = line < 1 ? ""
            : $"&line={line}&lineEnd={Math.Max(line, endLine) + 1}&lineStartColumn=1&lineEndColumn=1&lineStyle=plain";
        return $"{Repository(host, repoPath)}?path=/{SourceHostLinks.EscPath(relativePath)}&version=GC{SourceHostLinks.Esc(sha)}{lines}&_a=contents";
    }

    public string? Commit(SourceHostSettings host, string repoPath, string sha) =>
        $"{Repository(host, repoPath)}/commit/{SourceHostLinks.Esc(sha)}";

    public string? Compare(SourceHostSettings host, string repoPath, string from, string to) =>
        $"{Repository(host, repoPath)}/branchCompare?baseVersion=GC{SourceHostLinks.Esc(from)}&targetVersion=GC{SourceHostLinks.Esc(to)}";

    // {collection}/{project}/_git/{repo}[/…] or {collection}/_git/{repo}[/…].
    public string? RepoPathFromUrl(IReadOnlyList<string> segments)
    {
        var git = segments.ToList().FindIndex(s => s.Equals("_git", StringComparison.OrdinalIgnoreCase));
        if (git is < 1 or > 2 || git + 1 >= segments.Count) return null;
        return string.Join('/', segments.Take(git).Append(SourceHostLinks.StripGit(segments[git + 1])));
    }
}

/// <summary>
/// Bitbucket Data Center (Bitbucket Server; not bitbucket.org). The repository path is
/// <c>{PROJECT_KEY}/{slug}</c>, or <c>~{user}/{slug}</c> for a personal repository:
/// <c>{base}/projects/{KEY}/repos/{slug}</c> / <c>{base}/users/{user}/repos/{slug}</c>.
///
/// File: <c>{repoUrl}/browse/{path}?at={sha}#10-20</c> (no "L"); commit
/// <c>{repoUrl}/commits/{sha}</c>; compare
/// <c>{repoUrl}/compare/commits?sourceBranch={to}&amp;targetBranch={from}</c> (source is the side with
/// the changes, target the base).
///
/// Verified 2026-12-10 against a public Bitbucket Data Center 8.19.24 instance (git.ecmwf.int): the
/// browse link at a full commit id with <c>#10-20</c> rendered that commit with exactly lines 10–20
/// marked as the target, and <c>/commits/{sha}</c> answered 200. The compare route exists (it
/// redirects an anonymous visitor to sign in, where an unknown compare route answers 404) but
/// whether it accepts raw commit ids could not be seen without an account — Atlassian's docs say the
/// compare page takes "branches, tags, or commits". GitLens's <c>branches/compare/…</c> form answered
/// 404 on that server and is not used.
/// </summary>
internal sealed class BitbucketDataCenterLinks : ISourceHostLinks
{
    public SourceHostKind Kind => SourceHostKind.BitbucketDataCenter;

    public bool IsValidRepoPath(string repoPath) =>
        SourceHostLinks.Segments(repoPath) is { Length: 2 } parts && SourceHostLinks.AllNonBlank(parts)
        && parts[0] != "~";

    public string Repository(SourceHostSettings host, string repoPath)
    {
        var parts = SourceHostLinks.Segments(repoPath);
        return parts[0].StartsWith('~')
            ? $"{host.WebBaseUrl}/users/{SourceHostLinks.Esc(parts[0][1..])}/repos/{SourceHostLinks.Esc(parts[1])}"
            : $"{host.WebBaseUrl}/projects/{SourceHostLinks.Esc(parts[0])}/repos/{SourceHostLinks.Esc(parts[1])}";
    }

    public string? File(SourceHostSettings host, string repoPath, string sha, string relativePath, int line, int endLine)
    {
        var anchor = line < 1 ? "" : endLine > line ? $"#{line}-{endLine}" : $"#{line}";
        return $"{Repository(host, repoPath)}/browse/{SourceHostLinks.EscPath(relativePath)}?at={SourceHostLinks.Esc(sha)}{anchor}";
    }

    public string? Commit(SourceHostSettings host, string repoPath, string sha) =>
        $"{Repository(host, repoPath)}/commits/{SourceHostLinks.Esc(sha)}";

    public string? Compare(SourceHostSettings host, string repoPath, string from, string to) =>
        $"{Repository(host, repoPath)}/compare/commits?sourceBranch={SourceHostLinks.Esc(to)}&targetBranch={SourceHostLinks.Esc(from)}";

    // projects/{KEY}/repos/{slug}/…, users/{user}/repos/{slug}/…, or a clone URL scm/{key}/{slug}.git.
    public string? RepoPathFromUrl(IReadOnlyList<string> segments)
    {
        if (segments.Count >= 4 && segments[2].Equals("repos", StringComparison.OrdinalIgnoreCase))
        {
            if (segments[0].Equals("projects", StringComparison.OrdinalIgnoreCase))
                return $"{segments[1]}/{segments[3]}";
            if (segments[0].Equals("users", StringComparison.OrdinalIgnoreCase))
                return $"~{segments[1]}/{segments[3]}";
        }
        if (segments.Count == 3 && segments[0].Equals("scm", StringComparison.OrdinalIgnoreCase))
            return $"{segments[1]}/{SourceHostLinks.StripGit(segments[2])}";
        return null;
    }
}

/// <summary>
/// Any other server: the operator's templates (<see cref="LinkTemplate"/>). No template, no link.
/// The repository path is the whole URL path after the base.
/// </summary>
internal sealed class GenericLinks : ISourceHostLinks
{
    public SourceHostKind Kind => SourceHostKind.Generic;

    public bool IsValidRepoPath(string repoPath) =>
        SourceHostLinks.Segments(repoPath) is { Length: >= 1 } parts && SourceHostLinks.AllNonBlank(parts);

    public string Repository(SourceHostSettings host, string repoPath) =>
        $"{host.WebBaseUrl}/{SourceHostLinks.EscPath(repoPath)}";

    public string? File(SourceHostSettings host, string repoPath, string sha, string relativePath, int line, int endLine) =>
        host.FileTemplate is { Length: > 0 } t
            ? LinkTemplate.Expand(t, new LinkTemplate.Values(repoPath, sha, relativePath,
                line < 1 ? null : line, line < 1 ? null : Math.Max(line, endLine), null, null))
            : null;

    public string? Commit(SourceHostSettings host, string repoPath, string sha) =>
        host.CommitTemplate is { Length: > 0 } t
            ? LinkTemplate.Expand(t, new LinkTemplate.Values(repoPath, sha, null, null, null, null, null))
            : null;

    public string? Compare(SourceHostSettings host, string repoPath, string from, string to) =>
        host.CompareTemplate is { Length: > 0 } t
            ? LinkTemplate.Expand(t, new LinkTemplate.Values(repoPath, null, null, null, null, from, to))
            : null;

    public string? RepoPathFromUrl(IReadOnlyList<string> segments)
    {
        if (segments.Count == 0) return null;
        var parts = segments.ToArray();
        parts[^1] = SourceHostLinks.StripGit(parts[^1]);
        return string.Join('/', parts);
    }
}
