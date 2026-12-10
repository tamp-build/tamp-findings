namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// Where a CI runner checks a repository out, so an absolute scanner path can be made repo-relative
/// for a link (TFND-307). Before this, only a GitHub-hosted runner's <c>/home/runner/work/</c> was
/// known (SecretProvenance, TFND-278); now each host carries its own list.
///
/// A root is an absolute path prefix ending in '/', written with forward slashes. Two wildcards:
/// <list type="bullet">
/// <item><c>*</c> — exactly one path segment, whatever it is;</item>
/// <item><c>{repo}</c> — the project's repository path, segment for segment (GitLab checks out to
/// <c>/builds/{group}/{subgroup}/{project}/</c>, whose depth only the repository path knows).</item>
/// </list>
/// Matching is ordinal: a runner writes its paths the same way every time, and a loose match would
/// strip a prefix that only resembles a checkout root and produce a link to the wrong file.
/// </summary>
public static class RunnerRoots
{
    public const int MaxRoots = 16;
    public const int MaxRootLength = 256;

    /// <summary>
    /// What a new host of each kind starts with. The operator edits them per host; these are the
    /// defaults each CI system documents for its hosted or default runner.
    /// </summary>
    public static IReadOnlyList<string> Defaults(SourceHostKind kind) => kind switch
    {
        // GitHub-hosted Linux runner: /home/runner/work/{repo-name}/{repo-name}/. Exactly the one
        // root findings knew before TFND-307 — byte-identical links for github.com depend on it.
        SourceHostKind.GitHub or SourceHostKind.GitHubEnterprise => ["/home/runner/work/*/*/"],
        // Forgejo Runner / act: the job runs in /workspace/{owner}/{repo} unless workdir_parent is set.
        SourceHostKind.Forgejo => ["/workspace/*/*/"],
        // GitLab Runner's Docker executor: CI_PROJECT_DIR = /builds/{namespace}/{project}.
        SourceHostKind.GitLab => ["/builds/{repo}/"],
        // Azure Pipelines Microsoft-hosted agents: $(Build.SourcesDirectory) = {work}/{n}/s.
        SourceHostKind.AzureDevOps => ["/home/vsts/work/*/s/", "D:/a/*/s/"],
        // Bitbucket Data Center has no runner of its own, and Generic is anything: the operator says.
        _ => [],
    };

    /// <summary>Null when <paramref name="root"/> is acceptable; otherwise why not.</summary>
    public static string? Validate(string root)
    {
        if (root.Length > MaxRootLength) return $"A runner root is longer than {MaxRootLength} characters: {root}";
        if (root.Any(char.IsControl)) return "A runner root must not contain control characters.";
        var r = root.Replace('\\', '/');
        var absolute = r.StartsWith('/') || (r.Length >= 3 && char.IsLetter(r[0]) && r[1] == ':' && r[2] == '/');
        if (!absolute) return $"A runner root must be an absolute path (/… or C:/…): {root}";
        if (!r.EndsWith('/')) return $"A runner root must end with '/': {root}";
        if (Segments(r).Length == 0) return $"A runner root must name at least one directory; '{root}' would claim every path.";
        if (Segments(r).Any(s => s.Length == 0)) return $"A runner root must not contain an empty segment (//): {root}";
        if (Segments(r).Any(s => s != "*" && s != "{repo}" && (s.Contains('*') || s.Contains('{') || s.Contains('}'))))
            return $"In a runner root, * and {{repo}} must each be a whole segment: {root}";
        return null;
    }

    /// <summary>Forward slashes, trimmed — how a root is stored.</summary>
    public static string Normalize(string root) => root.Trim().Replace('\\', '/');

    /// <summary>
    /// <paramref name="filePath"/> relative to the repository, or null when it is absolute and no root
    /// claims it (a guess would be a link to the wrong file). A relative path is returned as it is,
    /// less a leading "./".
    ///
    /// The longest matching root wins, and a root must leave something behind: the checkout directory
    /// itself is not a file.
    /// </summary>
    public static string? RepoRelative(string filePath, IEnumerable<string> roots, string? repoPath)
    {
        var p = filePath.Replace('\\', '/');
        var pathSegments = p.Split('/');

        int? consumed = null;
        foreach (var root in roots)
        {
            if (Match(Normalize(root), pathSegments, repoPath) is { } n && (consumed is null || n > consumed))
                consumed = n;
        }
        if (consumed is { } c)
        {
            var rest = string.Join('/', pathSegments[c..]);
            return rest.Length > 0 ? rest : null;
        }

        if (p.StartsWith('/') || (p.Length > 1 && p[1] == ':')) return null;
        return p.StartsWith("./", StringComparison.Ordinal) ? p[2..] : p;
    }

    // How many of the path's segments the root consumes, or null when it does not match.
    private static int? Match(string root, string[] path, string? repoPath)
    {
        if (!root.EndsWith('/')) return null;
        var pattern = root[..^1].Split('/');   // "/a/*/" → ["", "a", "*"]
        var i = 0;
        foreach (var seg in pattern)
        {
            if (seg == "{repo}")
            {
                if (string.IsNullOrEmpty(repoPath)) return null;
                foreach (var part in repoPath.Split('/'))
                {
                    if (i >= path.Length || !string.Equals(path[i], part, StringComparison.Ordinal)) return null;
                    i++;
                }
                continue;
            }
            if (i >= path.Length) return null;
            // "*" takes any one segment, even an empty one ("//"): that is how the single GitHub root
            // behaved before TFND-307, and the github.com links must not change.
            if (seg != "*" && !string.Equals(path[i], seg, StringComparison.Ordinal)) return null;
            i++;
        }
        // The root is a DIRECTORY: something has to follow it.
        return i < path.Length ? i : null;
    }

    private static string[] Segments(string root) => root.Trim('/').Split('/') is var s && root.Length > 1
        ? (root.Length >= 2 && root[1] == ':' ? s[1..] : s)
        : [];
}
