using Tamp.Findings.Application.Triage;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.Tests;

// TFND-278 addendum: where a secret finding came from, and a permalink only when it is honest.
public class SecretProvenanceTests
{
    [Fact]
    public void Parses_the_mappers_git_provenance()
    {
        var p = SecretProvenance.Parse("""{"mode":"git","commit":"5d60696abc"}""");
        Assert.Equal("git", p.Mode);
        Assert.Equal("5d60696abc", p.Commit);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{broken")]
    [InlineData("""{"mode":"filesystem","commit":null}""")]
    public void Anything_else_has_no_commit(string? source) =>
        Assert.Null(SecretProvenance.Parse(source).Commit);

    [Fact]
    public void Permalink_strips_the_github_runner_checkout_root()
    {
        var link = SecretProvenance.Permalink(GitHub("tamp-build/tamp-findings"), "be159b0",
            "/home/runner/work/tamp-findings/tamp-findings/src/Tamp.Findings.Api/Program.cs", 57);
        Assert.Equal("https://github.com/tamp-build/tamp-findings/blob/be159b0/src/Tamp.Findings.Api/Program.cs#L57", link);
    }

    [Fact]
    public void Permalink_escapes_path_segments()
    {
        var link = SecretProvenance.Permalink(GitHub("o/r"), "abc", "docs/x y/Tamp Redesign.dc.html", null);
        Assert.Equal("https://github.com/o/r/blob/abc/docs/x%20y/Tamp%20Redesign.dc.html", link);
    }

    [Theory]
    [InlineData(null, "abc", "a.cs")]          // no repository mapped
    [InlineData("o/r", null, "a.cs")]          // no commit
    [InlineData("o/r", "abc", "/opt/build/a.cs")]   // absolute path with an unknown root
    [InlineData("o/r", "abc", "C:/repos/x/a.cs")]
    public void No_permalink_when_it_would_be_a_guess(string? repo, string? commit, string path) =>
        Assert.Null(SecretProvenance.Permalink(repo is null ? null : GitHub(repo), commit, path, 1));

    // TFND-307: the runner root comes from the host. A Forgejo runner checks out to
    // /workspace/{owner}/{repo}/, which only a Forgejo host claims.
    [Fact]
    public void Permalink_strips_the_hosts_own_runner_root()
    {
        var forgejo = new SourceRepository(
            new SourceHostSettings(SourceHostKind.Forgejo, "http://git.home.local", RunnerRoots.Defaults(SourceHostKind.Forgejo)),
            "pocketparlour/server");
        Assert.Equal("http://git.home.local/pocketparlour/server/src/commit/abc/appsettings.json#L3",
            SecretProvenance.Permalink(forgejo, "abc", "/workspace/pocketparlour/server/appsettings.json", 3));
        // A GitHub runner path on a Forgejo project is not this host's checkout: no link.
        Assert.Null(SecretProvenance.Permalink(forgejo, "abc", "/home/runner/work/server/server/appsettings.json", 3));
    }

    private static SourceRepository GitHub(string repo) => new(SourceRepository.GitHubCom, repo);
}
