using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Domain.Tests;

// TFND-307: the rules around the link builders — runner roots, Generic templates, base URLs and
// resolving a pasted URL to a registered host.
public class SourceHostRulesTests
{
    // ---- runner roots ------------------------------------------------------------------------

    public static TheoryData<string, string[], string?, string?> Roots() => new()
    {
        // github.com's one root, as SecretProvenance knew it before TFND-307.
        { "/home/runner/work/app/app/src/Program.cs", ["/home/runner/work/*/*/"], "acme/app", "src/Program.cs" },
        { "\\home\\runner\\work\\app\\app\\src\\Program.cs", ["/home/runner/work/*/*/"], "acme/app", "src/Program.cs" },
        { "/home/runner/work/app/app/", ["/home/runner/work/*/*/"], "acme/app", null },   // the checkout itself
        { "/home/runner/work/app/app", ["/home/runner/work/*/*/"], "acme/app", null },
        { "/home/runner/work/app//src/x.cs", ["/home/runner/work/*/*/"], "acme/app", "src/x.cs" },
        { "/home/runner/work/app/app/c/", ["/home/runner/work/*/*/"], "acme/app", "c/" },
        // Forgejo Runner: /workspace/{owner}/{repo}/.
        { "/workspace/pocketparlour/server/appsettings.json", ["/workspace/*/*/"], "pocketparlour/server", "appsettings.json" },
        // GitLab: /builds/{repo}/ with nested groups — only the repository path knows the depth.
        { "/builds/group/sub/project/src/a.rb", ["/builds/{repo}/"], "group/sub/project", "src/a.rb" },
        { "/builds/group/other/src/a.rb", ["/builds/{repo}/"], "group/sub/project", null },
        { "/builds/group/sub/project/src/a.rb", ["/builds/{repo}/"], null, null },
        // Azure Pipelines, Linux and Windows hosted agents.
        { "/home/vsts/work/1/s/src/a.cs", ["/home/vsts/work/*/s/", "D:/a/*/s/"], "c/p/r", "src/a.cs" },
        { "D:\\a\\1\\s\\src\\a.cs", ["/home/vsts/work/*/s/", "D:/a/*/s/"], "c/p/r", "src/a.cs" },
        // The longest matching root wins.
        { "/ci/work/repo/sub/a.cs", ["/ci/work/", "/ci/work/*/"], "r", "sub/a.cs" },
        // No root claims it: an absolute path stays unlinked, a relative one passes through.
        { "/opt/build/a.cs", ["/home/runner/work/*/*/"], "acme/app", null },
        { "C:/repos/x/a.cs", [], "acme/app", null },
        { "./src/a.cs", [], "acme/app", "src/a.cs" },
        { "src/a.cs", ["/home/runner/work/*/*/"], "acme/app", "src/a.cs" },
        // Matching is ordinal.
        { "/Home/Runner/work/app/app/a.cs", ["/home/runner/work/*/*/"], "acme/app", null },
    };

    [Theory]
    [MemberData(nameof(Roots))]
    public void Runner_roots_make_absolute_paths_relative(string path, string[] roots, string? repo, string? expected) =>
        Assert.Equal(expected, RunnerRoots.RepoRelative(path, roots, repo));

    [Theory]
    [InlineData("/home/runner/work/*/*/", null)]
    [InlineData("/builds/{repo}/", null)]
    [InlineData("D:/a/*/s/", null)]
    [InlineData("D:\\a\\*\\s\\", null)]
    [InlineData("home/runner/", "absolute")]
    [InlineData("/home/runner", "end with")]
    [InlineData("/", "every path")]
    [InlineData("C:/", "every path")]
    [InlineData("/a//b/", "empty segment")]
    [InlineData("/a/b*/", "whole segment")]
    [InlineData("/a/{repo}x/", "whole segment")]
    public void Runner_root_validation(string root, string? error)
    {
        var result = RunnerRoots.Validate(root);
        if (error is null) Assert.Null(result);
        else Assert.Contains(error, result, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_kinds_default_roots_are_valid()
    {
        foreach (var kind in Enum.GetValues<SourceHostKind>())
            Assert.All(RunnerRoots.Defaults(kind), r => Assert.Null(RunnerRoots.Validate(r)));
        Assert.Equal(["/home/runner/work/*/*/"], RunnerRoots.Defaults(SourceHostKind.GitHub));
        Assert.Empty(RunnerRoots.Defaults(SourceHostKind.Generic));
    }

    [Fact]
    public void An_over_long_root_is_refused() =>
        Assert.NotNull(RunnerRoots.Validate("/" + new string('a', RunnerRoots.MaxRootLength) + "/"));

    // ---- Generic templates -------------------------------------------------------------------

    [Theory]
    [InlineData("https://git.example.com/{repo}/blob/{sha}/{path}#L{line}-{endLine}", LinkTemplate.Kind.File, null)]
    [InlineData("https://git.example.com/{repo}/commit/{sha}", LinkTemplate.Kind.Commit, null)]
    [InlineData("https://git.example.com/{repo}/compare/{from}..{to}", LinkTemplate.Kind.Compare, null)]
    [InlineData("https://GIT.example.com:443/{repo}/{path}", LinkTemplate.Kind.File, null)]   // same origin, spelled differently
    [InlineData("/{repo}/blob/{sha}/{path}", LinkTemplate.Kind.File, "absolute")]
    [InlineData("javascript:alert('{repo}')", LinkTemplate.Kind.File, "absolute")]
    [InlineData("ftp://git.example.com/{repo}", LinkTemplate.Kind.File, "absolute")]
    [InlineData("https://elsewhere.example/{repo}/{path}", LinkTemplate.Kind.File, "this host")]
    [InlineData("http://git.example.com/{repo}/{path}", LinkTemplate.Kind.File, "this host")]   // scheme is part of the origin
    [InlineData("https://git.example.com/{repo}/{branch}/{path}", LinkTemplate.Kind.File, "{branch}")]
    [InlineData("https://git.example.com/{repo}/commit/{path}", LinkTemplate.Kind.Commit, "{path}")]
    [InlineData("https://git.example.com/{repo}/compare/{sha}", LinkTemplate.Kind.Compare, "{sha}")]
    [InlineData("https://git.example.com/{repo} /{path}", LinkTemplate.Kind.File, "spaces")]
    public void Template_validation(string template, LinkTemplate.Kind kind, string? error)
    {
        var result = LinkTemplate.Validate(template, kind, "https://git.example.com");
        if (error is null) Assert.Null(result);
        else Assert.Contains(error, result, StringComparison.Ordinal);
    }

    [Fact]
    public void A_template_is_refused_without_a_valid_base_or_when_too_long()
    {
        Assert.NotNull(LinkTemplate.Validate("https://x.example/{repo}", LinkTemplate.Kind.File, "not a url"));
        Assert.NotNull(LinkTemplate.Validate("https://x.example/" + new string('a', SourceHostUrl.MaxTemplateLength),
            LinkTemplate.Kind.File, "https://x.example"));
    }

    [Fact]
    public void Template_values_are_escaped_and_missing_ones_expand_to_nothing()
    {
        var url = LinkTemplate.Expand("https://x.example/{repo}/{path}?at={sha}&l={line}&e={endLine}&f={from}&t={to}&u={unknown}",
            new LinkTemplate.Values("g/my repo", "a&b", "dir/x#y.cs", 3, null, null, "c d"));
        Assert.Equal("https://x.example/g/my%20repo/dir/x%23y.cs?at=a%26b&l=3&e=&f=&t=c%20d&u={unknown}", url);
    }

    [Fact]
    public void Every_placeholder_list_is_what_the_admin_screen_promises()
    {
        Assert.Equal(["repo", "sha", "path", "line", "endLine"], LinkTemplate.Allowed(LinkTemplate.Kind.File));
        Assert.Equal(["repo", "sha"], LinkTemplate.Allowed(LinkTemplate.Kind.Commit));
        Assert.Equal(["repo", "from", "to"], LinkTemplate.Allowed(LinkTemplate.Kind.Compare));
    }

    // ---- base URLs ---------------------------------------------------------------------------

    [Theory]
    [InlineData("https://github.com", "https://github.com")]
    [InlineData("https://github.com/", "https://github.com")]
    [InlineData("  HTTP://Git.Home.Local/  ", "http://git.home.local")]
    [InlineData("https://server:8443/tfs/", "https://server:8443/tfs")]
    [InlineData("https://server:443/tfs", "https://server/tfs")]
    public void Base_urls_are_normalised(string input, string expected)
    {
        Assert.Null(SourceHostUrl.NormalizeBase(input, out var normalized));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData(null, "required")]
    [InlineData("", "required")]
    [InlineData("git.example.com", "absolute")]
    [InlineData("ftp://git.example.com", "absolute")]
    [InlineData("https://user:pw@git.example.com", "user name")]
    [InlineData("https://git.example.com/?x=1", "query")]
    [InlineData("https://git.example.com/#top", "query")]
    [InlineData("https://git.example .com", "spaces")]
    public void Bad_base_urls_are_refused(string? input, string error) =>
        Assert.Contains(error, SourceHostUrl.NormalizeBase(input, out _), StringComparison.Ordinal);

    [Fact]
    public void An_over_long_base_url_is_refused() =>
        Assert.Contains("longer", SourceHostUrl.NormalizeBase("https://x.example/" + new string('a', 600), out _), StringComparison.Ordinal);

    // ---- resolving a pasted URL --------------------------------------------------------------

    private static readonly (string Item, string WebBaseUrl)[] Registry =
    [
        ("github", "https://github.com"),
        ("forgejo", "https://example.com"),
        ("gitlab", "https://example.com/gitlab"),
        ("lab", "http://git.home.local"),
    ];

    [Theory]
    [InlineData("https://github.com/acme/app/tree/main", "github", "acme/app/tree/main")]
    [InlineData("https://GitHub.com/acme/app", "github", "acme/app")]
    [InlineData("https://example.com/gitlab/group/sub/project", "gitlab", "group/sub/project")]   // longest base wins
    [InlineData("https://example.com/gitlabby/x", "forgejo", "gitlabby/x")]                     // whole segments only
    [InlineData("https://example.com/owner/repo?tab=readme#x", "forgejo", "owner/repo")]
    [InlineData("http://git.home.local/pocketparlour/server", "lab", "pocketparlour/server")]
    [InlineData("https://example.com/a%20b/c", "forgejo", "a b/c")]
    public void A_pasted_url_resolves_to_the_longest_matching_host(string url, string host, string rest)
    {
        var hit = SourceHostUrl.Resolve(url, Registry);
        Assert.NotNull(hit);
        Assert.Equal(host, hit.Value.Match);
        Assert.Equal(rest, string.Join('/', hit.Value.Remainder));
    }

    [Theory]
    [InlineData("https://git.home.local/pocketparlour/server")]   // https ≠ the registered http origin
    [InlineData("https://gitlab.com/x/y")]
    [InlineData("ssh://git@github.com/acme/app.git")]
    [InlineData("acme/app")]
    public void An_unregistered_origin_resolves_to_nothing(string url) =>
        Assert.Null(SourceHostUrl.Resolve(url, Registry));

    [Fact]
    public void Origins_ignore_case_and_the_default_port()
    {
        Assert.Equal("https://github.com", SourceHostUrl.Origin(new Uri("HTTPS://GitHub.com:443/a")));
        Assert.Equal("http://git.home.local:3000", SourceHostUrl.Origin(new Uri("http://git.home.local:3000/x")));
        Assert.True(SourceHostUrl.SameOrigin(new Uri("http://a.example/x"), new Uri("http://A.example:80/y")));
        Assert.False(SourceHostUrl.SameOrigin(new Uri("http://a.example/x"), new Uri("https://a.example/x")));
    }
}
