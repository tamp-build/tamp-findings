using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Domain.Tests;

// TFND-307: browser links into every kind of source host. Table-driven, one row per kind per link, and
// every expected URL below is a format that was checked against a live server or the vendor's own
// tooling before it was written down (see the comment on each ISourceHostLinks implementation).
public class SourceHostLinksTests
{
    private const string Sha = "0123456789abcdef0123456789abcdef01234567";
    private const string Old = "1111111111111111111111111111111111111111";

    private static SourceHostSettings Host(SourceHostKind kind, string webBase,
        string? file = null, string? commit = null, string? compare = null) =>
        new(kind, webBase, RunnerRoots.Defaults(kind), file, commit, compare);

    private static readonly Dictionary<string, SourceHostSettings> Hosts = new()
    {
        ["github"] = SourceRepository.GitHubCom,
        ["ghe"] = Host(SourceHostKind.GitHubEnterprise, "https://ghe.example.com"),
        ["forgejo"] = Host(SourceHostKind.Forgejo, "http://git.home.local"),
        ["gitlab"] = Host(SourceHostKind.GitLab, "https://gitlab.example.com/gitlab"),
        ["ado"] = Host(SourceHostKind.AzureDevOps, "https://ado.example.com/tfs"),
        ["adocloud"] = Host(SourceHostKind.AzureDevOps, "https://dev.azure.com"),
        ["bitbucket"] = Host(SourceHostKind.BitbucketDataCenter, "https://bitbucket.example.com"),
        ["generic"] = Host(SourceHostKind.Generic, "https://cgit.example.com",
            file: "https://cgit.example.com/{repo}/tree/{path}?id={sha}#n{line}",
            commit: "https://cgit.example.com/{repo}/commit/?id={sha}",
            compare: "https://cgit.example.com/{repo}/diff/?id={to}&id2={from}"),
    };

    public static TheoryData<string, string, int, int, string> Files() => new()
    {
        // GitHub and Enterprise: #L10-L20.
        { "github", "acme/app", 10, 20, $"https://github.com/acme/app/blob/{Sha}/src/Api/Program.cs#L10-L20" },
        { "github", "acme/app", 10, 10, $"https://github.com/acme/app/blob/{Sha}/src/Api/Program.cs#L10" },
        { "github", "acme/app", 0, 0, $"https://github.com/acme/app/blob/{Sha}/src/Api/Program.cs" },
        { "ghe", "acme/app", 10, 20, $"https://ghe.example.com/acme/app/blob/{Sha}/src/Api/Program.cs#L10-L20" },
        // Forgejo / Gitea: /src/commit/, #L10-L20.
        { "forgejo", "pocketparlour/server", 10, 20, $"http://git.home.local/pocketparlour/server/src/commit/{Sha}/src/Api/Program.cs#L10-L20" },
        { "forgejo", "pocketparlour/server", 7, 7, $"http://git.home.local/pocketparlour/server/src/commit/{Sha}/src/Api/Program.cs#L7" },
        // GitLab: /-/blob/, #L10-20, nested subgroups, a base with a path.
        { "gitlab", "group/sub/deeper/project", 10, 20, $"https://gitlab.example.com/gitlab/group/sub/deeper/project/-/blob/{Sha}/src/Api/Program.cs#L10-20" },
        { "gitlab", "group/project", 3, 3, $"https://gitlab.example.com/gitlab/group/project/-/blob/{Sha}/src/Api/Program.cs#L3" },
        // Azure DevOps: collection/project/repo, version=GC{sha}, the whole-line range ends at column 1 of the next line.
        { "ado", "DefaultCollection/Shop/shop-api", 10, 20, $"https://ado.example.com/tfs/DefaultCollection/Shop/_git/shop-api?path=/src/Api/Program.cs&version=GC{Sha}&line=10&lineEnd=21&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents" },
        { "adocloud", "contoso/Shop/shop-api", 4, 4, $"https://dev.azure.com/contoso/Shop/_git/shop-api?path=/src/Api/Program.cs&version=GC{Sha}&line=4&lineEnd=5&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents" },
        { "ado", "DefaultCollection/shop-api", 0, 0, $"https://ado.example.com/tfs/DefaultCollection/_git/shop-api?path=/src/Api/Program.cs&version=GC{Sha}&_a=contents" },
        // Bitbucket Data Center: /browse/{path}?at={sha}#10-20, personal repositories under /users/.
        { "bitbucket", "SHOP/api", 10, 20, $"https://bitbucket.example.com/projects/SHOP/repos/api/browse/src/Api/Program.cs?at={Sha}#10-20" },
        { "bitbucket", "~alice/scratch", 5, 5, $"https://bitbucket.example.com/users/alice/repos/scratch/browse/src/Api/Program.cs?at={Sha}#5" },
        // Generic: the operator's template, values escaped.
        { "generic", "tools/app", 10, 20, $"https://cgit.example.com/tools/app/tree/src/Api/Program.cs?id={Sha}#n10" },
        { "generic", "tools/app", 0, 0, $"https://cgit.example.com/tools/app/tree/src/Api/Program.cs?id={Sha}#n" },
    };

    [Theory]
    [MemberData(nameof(Files))]
    public void File_at_commit(string host, string repo, int line, int endLine, string expected) =>
        Assert.Equal(expected, new SourceRepository(Hosts[host], repo).File(Sha, "src/Api/Program.cs", line, endLine));

    public static TheoryData<string, string, string, string> Commits() => new()
    {
        { "github", "acme/app", $"https://github.com/acme/app/commit/{Sha}", $"https://github.com/acme/app/compare/{Old}...{Sha}" },
        { "ghe", "acme/app", $"https://ghe.example.com/acme/app/commit/{Sha}", $"https://ghe.example.com/acme/app/compare/{Old}...{Sha}" },
        { "forgejo", "pp/server", $"http://git.home.local/pp/server/commit/{Sha}", $"http://git.home.local/pp/server/compare/{Old}...{Sha}" },
        { "gitlab", "g/s/p", $"https://gitlab.example.com/gitlab/g/s/p/-/commit/{Sha}", $"https://gitlab.example.com/gitlab/g/s/p/-/compare/{Old}...{Sha}" },
        { "ado", "Coll/Proj/repo", $"https://ado.example.com/tfs/Coll/Proj/_git/repo/commit/{Sha}", $"https://ado.example.com/tfs/Coll/Proj/_git/repo/branchCompare?baseVersion=GC{Old}&targetVersion=GC{Sha}" },
        { "bitbucket", "SHOP/api", $"https://bitbucket.example.com/projects/SHOP/repos/api/commits/{Sha}", $"https://bitbucket.example.com/projects/SHOP/repos/api/compare/commits?sourceBranch={Sha}&targetBranch={Old}" },
        { "generic", "tools/app", $"https://cgit.example.com/tools/app/commit/?id={Sha}", $"https://cgit.example.com/tools/app/diff/?id={Sha}&id2={Old}" },
    };

    [Theory]
    [MemberData(nameof(Commits))]
    public void Commit_and_compare(string host, string repo, string commit, string compare)
    {
        var source = new SourceRepository(Hosts[host], repo);
        Assert.Equal(commit, source.Commit(Sha));
        Assert.Equal(compare, source.Compare(Old, Sha));
    }

    public static TheoryData<string, string, string> RepoHomes() => new()
    {
        { "github", "acme/app", "https://github.com/acme/app" },
        { "forgejo", "pp/server", "http://git.home.local/pp/server" },
        { "gitlab", "g/s/p", "https://gitlab.example.com/gitlab/g/s/p" },
        { "ado", "Coll/Proj/repo", "https://ado.example.com/tfs/Coll/Proj/_git/repo" },
        { "ado", "Coll/repo", "https://ado.example.com/tfs/Coll/_git/repo" },
        { "bitbucket", "SHOP/api", "https://bitbucket.example.com/projects/SHOP/repos/api" },
        { "bitbucket", "~alice/scratch", "https://bitbucket.example.com/users/alice/repos/scratch" },
        { "generic", "tools/app", "https://cgit.example.com/tools/app" },
    };

    [Theory]
    [MemberData(nameof(RepoHomes))]
    public void Repository_home(string host, string repo, string expected) =>
        Assert.Equal(expected, new SourceRepository(Hosts[host], repo).Url);

    // A pasted browser URL, after the host's base, back to the repository path. Anything after the
    // repository — a branch, a file, a query — is ignored, and a clone URL's ".git" is dropped.
    public static TheoryData<SourceHostKind, string, string?> PastedUrls() => new()
    {
        { SourceHostKind.GitHub, "acme/app", "acme/app" },
        { SourceHostKind.GitHub, "acme/app.git", "acme/app" },
        { SourceHostKind.GitHub, "acme/app/tree/main/src", "acme/app" },
        { SourceHostKind.GitHub, "acme", null },
        { SourceHostKind.GitHubEnterprise, "acme/app/pull/4", "acme/app" },
        { SourceHostKind.Forgejo, "pocketparlour/server/src/branch/main", "pocketparlour/server" },
        { SourceHostKind.Forgejo, "pocketparlour", null },
        // GitLab: everything before /-/ is the project, however deep.
        { SourceHostKind.GitLab, "group/sub/deeper/project", "group/sub/deeper/project" },
        { SourceHostKind.GitLab, "group/sub/project/-/tree/main", "group/sub/project" },
        { SourceHostKind.GitLab, "group/sub/project.git", "group/sub/project" },
        { SourceHostKind.GitLab, "lonely", null },
        // Azure DevOps: the segments around _git.
        { SourceHostKind.AzureDevOps, "DefaultCollection/Shop/_git/shop-api", "DefaultCollection/Shop/shop-api" },
        { SourceHostKind.AzureDevOps, "contoso/Shop/_git/shop-api/pullrequest/12", "contoso/Shop/shop-api" },
        { SourceHostKind.AzureDevOps, "DefaultCollection/_git/Shop", "DefaultCollection/Shop" },
        { SourceHostKind.AzureDevOps, "Shop/shop-api", null },
        { SourceHostKind.AzureDevOps, "a/b/c/_git/repo", null },
        { SourceHostKind.AzureDevOps, "Coll/Proj/_git", null },
        // Bitbucket Data Center: projects/KEY/repos/slug, users/name/repos/slug, scm/key/slug.git.
        { SourceHostKind.BitbucketDataCenter, "projects/SHOP/repos/api/browse/src", "SHOP/api" },
        { SourceHostKind.BitbucketDataCenter, "users/alice/repos/scratch", "~alice/scratch" },
        { SourceHostKind.BitbucketDataCenter, "scm/shop/api.git", "shop/api" },
        { SourceHostKind.BitbucketDataCenter, "projects/SHOP", null },
        { SourceHostKind.Generic, "tools/app.git", "tools/app" },
        { SourceHostKind.Generic, "app", "app" },
    };

    [Theory]
    [MemberData(nameof(PastedUrls))]
    public void Repository_path_from_a_pasted_url(SourceHostKind kind, string rest, string? expected) =>
        Assert.Equal(expected, SourceHostLinks.For(kind).RepoPathFromUrl(rest.Split('/')));

    [Theory]
    [InlineData(SourceHostKind.GitHub, "acme/app", true)]
    [InlineData(SourceHostKind.GitHub, "acme/app/extra", false)]
    [InlineData(SourceHostKind.GitHub, "acme/", false)]
    [InlineData(SourceHostKind.Forgejo, "a/b", true)]
    [InlineData(SourceHostKind.Forgejo, "a", false)]
    [InlineData(SourceHostKind.GitLab, "a/b/c/d", true)]
    [InlineData(SourceHostKind.GitLab, "a/-/b", false)]
    [InlineData(SourceHostKind.AzureDevOps, "c/p/r", true)]
    [InlineData(SourceHostKind.AzureDevOps, "c/r", true)]
    [InlineData(SourceHostKind.AzureDevOps, "r", false)]
    [InlineData(SourceHostKind.AzureDevOps, "a/b/c/d", false)]
    [InlineData(SourceHostKind.AzureDevOps, "c/_git/r", false)]
    [InlineData(SourceHostKind.BitbucketDataCenter, "KEY/repo", true)]
    [InlineData(SourceHostKind.BitbucketDataCenter, "~/repo", false)]
    [InlineData(SourceHostKind.BitbucketDataCenter, "KEY/repo/x", false)]
    [InlineData(SourceHostKind.Generic, "x", true)]
    [InlineData(SourceHostKind.Generic, "x//y", false)]
    public void Repository_path_shapes(SourceHostKind kind, string repoPath, bool valid) =>
        Assert.Equal(valid, SourceHostLinks.For(kind).IsValidRepoPath(repoPath));

    [Fact]
    public void Values_are_escaped_so_a_path_cannot_end_the_url_early()
    {
        var github = new SourceRepository(SourceRepository.GitHubCom, "acme/app");
        Assert.Equal($"https://github.com/acme/app/blob/{Sha}/docs/a%20b%23c%3F.md#L1",
            github.File(Sha, "docs/a b#c?.md", 1, 1));

        var generic = new SourceRepository(Hosts["generic"], "tools/my app");
        Assert.Equal($"https://cgit.example.com/tools/my%20app/tree/x%26y.cs?id={Sha}#n2",
            generic.File(Sha, "x&y.cs", 2, 2));
    }

    [Theory]
    [InlineData(null, "src/a.cs")]               // no commit
    [InlineData(Sha, null)]                      // no path
    [InlineData(Sha, "/home/runner/x/a.cs")]     // absolute: would 404
    [InlineData(Sha, "C:/repos/x/a.cs")]
    [InlineData(Sha, "file:///repo/a.cs")]
    public void No_file_link_when_it_would_be_a_guess(string? sha, string? path)
    {
        foreach (var host in Hosts.Values)
            Assert.Null(new SourceRepository(host, "acme/app").File(sha, path, 1, 1));
    }

    [Fact]
    public void An_unaddressable_repository_path_gets_no_links()
    {
        var bad = new SourceRepository(SourceRepository.GitHubCom, "https://github.com/acme/app");
        Assert.False(bad.IsAddressable);
        Assert.Null(bad.Url);
        Assert.Null(bad.File(Sha, "a.cs", 1, 1));
        Assert.Null(bad.Commit(Sha));
        Assert.Null(bad.Compare(Old, Sha));
    }

    [Fact]
    public void A_generic_host_without_a_template_links_nothing_for_it()
    {
        var bare = new SourceRepository(
            new SourceHostSettings(SourceHostKind.Generic, "https://x.example", [], "https://x.example/{repo}/{path}"),
            "r");
        Assert.NotNull(bare.File(Sha, "a.cs", 1, 1));
        Assert.Null(bare.Commit(Sha));
        Assert.Null(bare.Compare(Old, Sha));
        Assert.Null(bare.Compare(null, Sha));
    }

    // ---- github.com is byte-identical to before TFND-307 --------------------------------

    // The GitHub-only builder this replaced (FindingCodeQuery.Permalink + FindingHistory.Compare as of
    // e6400e4), verbatim. Every link findings emitted for a github.com project before TFND-307 must come
    // out of the new code unchanged; this is the oracle.
    private static string? LegacyPermalink(string? repository, string? commitSha, string? relativePath, int line, int endLine)
    {
        if (string.IsNullOrWhiteSpace(repository) || string.IsNullOrWhiteSpace(commitSha)
            || string.IsNullOrWhiteSpace(relativePath) || !Values.RepoPath.IsRelative(relativePath))
            return null;
        var parts = repository.Split('/');
        if (parts.Length != 2 || parts.Any(string.IsNullOrWhiteSpace)) return null;

        var path = string.Join('/', Values.RepoPath.Normalize(relativePath).Split('/').Select(Uri.EscapeDataString));
        var anchor = line < 1 ? "" : endLine > line ? $"#L{line}-L{endLine}" : $"#L{line}";
        return $"https://github.com/{Uri.EscapeDataString(parts[0])}/{Uri.EscapeDataString(parts[1])}/blob/{Uri.EscapeDataString(commitSha)}/{path}{anchor}";
    }

    private static string? LegacyCompare(string? repo, string from, string to)
    {
        if (string.IsNullOrWhiteSpace(repo) || repo.Split('/') is not { Length: 2 } parts || parts.Any(string.IsNullOrWhiteSpace)) return null;
        return $"https://github.com/{Uri.EscapeDataString(parts[0])}/{Uri.EscapeDataString(parts[1])}/compare/{Uri.EscapeDataString(from)}...{Uri.EscapeDataString(to)}";
    }

    public static TheoryData<string, string?, string?, int, int> LegacyCases() => new()
    {
        { "tamp-build/tamp-findings", Sha, "src/Tamp.Findings.Api/Program.cs", 57, 57 },
        { "tamp-build/tamp-findings", Sha, "src/Tamp.Findings.Api/Program.cs", 57, 64 },
        { "tamp-build/tamp-findings", Sha, "src/Tamp.Findings.Api/Program.cs", 0, -1 },
        { "tamp-build/tamp-core", "be159b0", "./src/x.cs", 3, 2 },
        { "tamp-build/tamp-core", "be159b0", "src\\Windows\\Path.cs", 1, 1 },
        { "tamp-build/tamp-core", "be159b0", "/src/leading-slash.cs", 1, 1 },
        { "o/r", "abc", "docs/x y/Tamp Redesign.dc.html", 0, 0 },
        { "o/r", "a b", "π/ü.cs", 9, 12 },
        { "acme/app", "abc123", "src/A b.cs", 5, 5 },
        { "acme/app", null, "src/A.cs", 5, 5 },
        { "acme/app", "abc123", "/home/runner/src/A.cs", 5, 5 },
        { "acme/app", "abc123", "file:///home/runner/src/A.cs", 5, 5 },
        { "acme/app", "abc123", "C:/repos/A.cs", 5, 5 },
        { "acme/app", "  ", "src/A.cs", 5, 5 },
        { "acme/app", "abc123", null, 5, 5 },
        { "acme/app/extra", "abc123", "src/A.cs", 5, 5 },
        { "https://github.com/acme/app", "abc123", "src/A.cs", 5, 5 },
        { "acme/", "abc123", "src/A.cs", 5, 5 },
    };

    [Theory]
    [MemberData(nameof(LegacyCases))]
    public void GitHub_com_file_links_are_byte_identical_to_before(string repo, string? sha, string? path, int line, int endLine) =>
        Assert.Equal(LegacyPermalink(repo, sha, path, line, endLine),
            new SourceRepository(SourceRepository.GitHubCom, repo).File(sha, path, line, endLine));

    [Theory]
    [InlineData("tamp-build/tamp-findings", Old, Sha)]
    [InlineData("o/r", "a b", "c/d")]
    [InlineData("acme/app/extra", Old, Sha)]
    [InlineData("acme/", Old, Sha)]
    public void GitHub_com_compare_links_are_byte_identical_to_before(string repo, string from, string to) =>
        Assert.Equal(LegacyCompare(repo, from, to), new SourceRepository(SourceRepository.GitHubCom, repo).Compare(from, to));
}
