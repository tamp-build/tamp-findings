using PathRules = Tamp.Findings.Domain.Values.RepoPath;

namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// A project's repository on a registered, enabled host (TFND-307): everything a browser link into it
/// needs, and nothing else. The one place that decides WHETHER a link can be honest — a commit, a
/// repo-relative path, a repository path the kind can address — before the kind's builder spells it.
///
/// Null links rather than guesses, as FindingCodeQuery.Permalink has done since TFND-276: a link to
/// the wrong file or to a 404 is worse than no link, because it looks like evidence.
/// </summary>
public sealed record SourceRepository(SourceHostSettings Host, string RepoPath)
{
    /// <summary>The github.com host as it is seeded: what every project mapped before TFND-307 now points at.</summary>
    public static SourceHostSettings GitHubCom { get; } = new(
        SourceHostKind.GitHub, "https://github.com", RunnerRoots.Defaults(SourceHostKind.GitHub));

    private ISourceHostLinks Links => SourceHostLinks.For(Host.Kind);

    /// <summary>True when the repository path has the shape this host's kind can address.</summary>
    public bool IsAddressable => !string.IsNullOrWhiteSpace(RepoPath) && Links.IsValidRepoPath(RepoPath);

    /// <summary>The repository's home page, or null when the path cannot be addressed.</summary>
    public string? Url => IsAddressable ? Links.Repository(Host, RepoPath) : null;

    /// <summary>
    /// The flagged lines AT THE SCANNED COMMIT — evidence, not "the file as it is today". Null unless
    /// there is a commit and the path is repo-relative; a link built from an absolute runner path would 404.
    /// </summary>
    public string? File(string? commitSha, string? relativePath, int line, int endLine)
    {
        if (!IsAddressable || string.IsNullOrWhiteSpace(commitSha)
            || string.IsNullOrWhiteSpace(relativePath) || !PathRules.IsRelative(relativePath))
            return null;
        return Links.File(Host, RepoPath, commitSha, PathRules.Normalize(relativePath), line, endLine);
    }

    public string? Commit(string? commitSha) =>
        !IsAddressable || string.IsNullOrWhiteSpace(commitSha) ? null : Links.Commit(Host, RepoPath, commitSha);

    public string? Compare(string? from, string? to) =>
        !IsAddressable || string.IsNullOrWhiteSpace(from) || string.IsNullOrWhiteSpace(to)
            ? null
            : Links.Compare(Host, RepoPath, from, to);

    /// <summary>A scanner path made repo-relative by this host's runner roots (<see cref="RunnerRoots"/>).</summary>
    public string? RepoRelative(string filePath) => RunnerRoots.RepoRelative(filePath, Host.RunnerRoots, RepoPath);
}
