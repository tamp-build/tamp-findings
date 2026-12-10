using Tamp.Findings.Api.Ingest;
using Xunit;

namespace Tamp.Findings.Api.Tests;

// TFND-297: ?ciRunUrl= on POST /ingest/build-run is caller-supplied and becomes an href on the build history
// page. Only an absolute https URL of at most 512 characters with no whitespace is accepted; anything else is
// refused with a reason, never dropped.
public class CiRunUrlValidatorTests
{
    [Theory]
    [InlineData("https://github.com/tamp-build/tamp-syft/actions/runs/48395281130")]
    [InlineData("https://ci.example.test/job/7?attempt=2#log")]
    [InlineData("HTTPS://github.com/a/b/actions/runs/1")]
    public void An_absolute_https_url_is_accepted(string url) =>
        Assert.Null(CiRunUrlValidator.Validate(url));

    [Fact]
    public void Absent_is_accepted() => Assert.Null(CiRunUrlValidator.Validate(null));

    [Theory]
    [InlineData("http://github.com/a/b/actions/runs/1", "https")]
    [InlineData("javascript:alert(1)", "https")]
    [InlineData("ftp://ci.example.test/run/1", "https")]
    [InlineData("file:///etc/passwd", "https")]
    [InlineData("/tamp-build/tamp-syft/actions/runs/1", "")]
    [InlineData("github.com/a/b/actions/runs/1", "absolute")]
    [InlineData("actions/runs/1", "absolute")]
    [InlineData("https://github.com/a b", "whitespace")]
    [InlineData(" https://github.com/a", "whitespace")]
    [InlineData("https://github.com/a\n", "whitespace")]
    [InlineData("https://github.com/a\tb", "whitespace")]
    [InlineData("", "empty")]
    public void Anything_else_is_refused_with_a_reason(string url, string reason)
    {
        var error = CiRunUrlValidator.Validate(url);
        Assert.NotNull(error);
        Assert.Contains(reason, error, StringComparison.Ordinal);
    }

    [Fact]
    public void At_most_512_characters()
    {
        var prefix = "https://github.com/";
        var ok = prefix + new string('a', 512 - prefix.Length);
        Assert.Null(CiRunUrlValidator.Validate(ok));

        var error = CiRunUrlValidator.Validate(ok + "a");
        Assert.NotNull(error);
        Assert.Contains("513 characters", error, StringComparison.Ordinal);
    }

    // TFND-307: plain http only to an enabled registered source host's origin — the source-host
    // registry is the allowlist (ADR 0020). The caller passes those origins; nothing else changes.
    private static readonly string[] LabForgejo = ["http://git.home.local"];

    [Theory]
    [InlineData("http://git.home.local/pocketparlour/server/actions/runs/12")]
    [InlineData("HTTP://Git.Home.Local/pocketparlour/server/actions/runs/12")]
    [InlineData("http://git.home.local:80/a/b/actions/runs/1")]
    public void Http_to_a_registered_host_is_accepted(string url) =>
        Assert.Null(CiRunUrlValidator.Validate(url, LabForgejo));

    [Theory]
    [InlineData("http://git.home.local:3000/a/b/actions/runs/1")]   // another port is another origin
    [InlineData("http://git.elsewhere.local/a/b/actions/runs/1")]
    [InlineData("http://github.com/a/b/actions/runs/1")]
    public void Http_anywhere_else_is_refused_exactly_as_before(string url)
    {
        Assert.Equal("ciRunUrl must use https, not http", CiRunUrlValidator.Validate(url, LabForgejo));
        Assert.Equal("ciRunUrl must use https, not http", CiRunUrlValidator.Validate(url));
    }

    [Theory]
    [InlineData("ftp://git.home.local/run/1", "https")]
    [InlineData("javascript:alert(1)", "https")]
    [InlineData("http://git.home.local/a b", "whitespace")]
    public void A_registered_host_widens_nothing_but_the_http_scheme(string url, string reason) =>
        Assert.Contains(reason, CiRunUrlValidator.Validate(url, LabForgejo), StringComparison.Ordinal);
}
