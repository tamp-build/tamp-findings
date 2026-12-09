using Tamp.Findings.Application.Triage;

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
        var link = SecretProvenance.Permalink("tamp-build/tamp-findings", "be159b0",
            "/home/runner/work/tamp-findings/tamp-findings/src/Tamp.Findings.Api/Program.cs", 57);
        Assert.Equal("https://github.com/tamp-build/tamp-findings/blob/be159b0/src/Tamp.Findings.Api/Program.cs#L57", link);
    }

    [Fact]
    public void Permalink_escapes_path_segments()
    {
        var link = SecretProvenance.Permalink("o/r", "abc", "docs/x y/Tamp Redesign.dc.html", null);
        Assert.Equal("https://github.com/o/r/blob/abc/docs/x%20y/Tamp%20Redesign.dc.html", link);
    }

    [Theory]
    [InlineData(null, "abc", "a.cs")]          // no repository mapped
    [InlineData("o/r", null, "a.cs")]          // no commit
    [InlineData("o/r", "abc", "/opt/build/a.cs")]   // absolute path with an unknown root
    [InlineData("o/r", "abc", "C:/repos/x/a.cs")]
    public void No_permalink_when_it_would_be_a_guess(string? repo, string? commit, string path) =>
        Assert.Null(SecretProvenance.Permalink(repo, commit, path, 1));
}
