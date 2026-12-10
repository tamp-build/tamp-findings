using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Domain.Tests;

// TFND-308: the pure rules behind GitHub Enterprise Server — where a host's API lives, how a request URI
// is built under it, and which GitHub server a sign-in provider talks to and how its users are keyed.
public class GitHubEnterpriseRulesTests
{
    // ---- API address ---------------------------------------------------------------------------

    [Theory]
    [InlineData(SourceHostKind.GitHub, "https://github.com", "https://api.github.com/")]
    [InlineData(SourceHostKind.GitHubEnterprise, "https://ghe.corp.test", "https://ghe.corp.test/api/v3/")]
    [InlineData(SourceHostKind.GitHubEnterprise, "https://corp.test/github/", "https://corp.test/github/api/v3/")]
    // TFND-309: the four commit-status kinds' documented REST roots. Generic has no API.
    [InlineData(SourceHostKind.Forgejo, "http://git.home.local", "http://git.home.local/api/v1/")]
    [InlineData(SourceHostKind.GitLab, "https://gitlab.corp.test", "https://gitlab.corp.test/api/v4/")]
    [InlineData(SourceHostKind.GitLab, "https://corp.test/gitlab/", "https://corp.test/gitlab/api/v4/")]
    [InlineData(SourceHostKind.AzureDevOps, "https://dev.azure.com", "https://dev.azure.com/")]
    [InlineData(SourceHostKind.AzureDevOps, "https://ado.corp.test/tfs", "https://ado.corp.test/tfs/")]
    [InlineData(SourceHostKind.BitbucketDataCenter, "https://bitbucket.corp.test", "https://bitbucket.corp.test/rest/")]
    [InlineData(SourceHostKind.Generic, "https://cgit.corp.test", null)]
    public void Each_kind_has_its_default_api_address(SourceHostKind kind, string web, string? expected) =>
        Assert.Equal(expected, SourceHostApi.DefaultFor(kind, web));

    [Theory]
    [InlineData("https://ghe.corp.test/api/v3", "https://ghe.corp.test/api/v3/")]
    [InlineData(" HTTPS://GHE.corp.test:443/api/v3/// ", "https://ghe.corp.test/api/v3/")]
    [InlineData("http://ghe.corp.test:8080/api/v3/", "http://ghe.corp.test:8080/api/v3/")]
    public void An_api_address_is_normalised_with_one_trailing_slash(string input, string expected)
    {
        Assert.Null(SourceHostApi.Normalize(input, out var normalized));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData("", "API address is required")]
    [InlineData("ghe.corp.test/api/v3", "API address must be an absolute")]
    [InlineData("https://user:pw@ghe.corp.test/api/v3", "user name or password")]
    [InlineData("https://ghe.corp.test/api/v3?x=1", "query string")]
    [InlineData("ftp://ghe.corp.test/api/v3", "absolute http or https")]
    public void A_bad_api_address_is_refused_in_its_own_words(string input, string error) =>
        Assert.Contains(error, SourceHostApi.Normalize(input, out _), StringComparison.Ordinal);

    [Theory]
    // The trailing slash is what keeps /api/v3: without it Uri would resolve "repos/x" from /api/.
    [InlineData("https://ghe.corp.test/api/v3/", "repos/a/b/installation", "https://ghe.corp.test/api/v3/repos/a/b/installation")]
    [InlineData("https://ghe.corp.test/api/v3", "repos/a/b/installation", "https://ghe.corp.test/api/v3/repos/a/b/installation")]
    // A leading slash would resolve from the origin and drop /api/v3.
    [InlineData("https://ghe.corp.test/api/v3/", "/app/installations/1/access_tokens", "https://ghe.corp.test/api/v3/app/installations/1/access_tokens")]
    [InlineData("https://api.github.com/", "repos/a/b/check-runs", "https://api.github.com/repos/a/b/check-runs")]
    public void A_request_resolves_under_the_api_address(string api, string relative, string expected) =>
        Assert.Equal(expected, SourceHostApi.Resolve(api, relative).AbsoluteUri);

    [Theory]
    [InlineData(SourceHostKind.GitHub, true)]
    [InlineData(SourceHostKind.GitHubEnterprise, true)]
    [InlineData(SourceHostKind.Forgejo, false)]
    [InlineData(SourceHostKind.GitLab, false)]
    [InlineData(SourceHostKind.AzureDevOps, false)]
    [InlineData(SourceHostKind.BitbucketDataCenter, false)]
    [InlineData(SourceHostKind.Generic, false)]
    public void Only_the_github_kinds_take_check_runs(SourceHostKind kind, bool expected) =>
        Assert.Equal(expected, SourceHostApi.PublishesGitHubChecks(kind));

    // ---- sign-in server ------------------------------------------------------------------------

    [Fact]
    public void Github_com_endpoints_are_spelled_exactly_as_before()
    {
        var com = GitHubServer.For(null);
        Assert.Same(GitHubServer.GitHubCom, com);
        Assert.Same(GitHubServer.GitHubCom, GitHubServer.For("  "));
        Assert.True(com.IsGitHubCom);
        Assert.Equal("https://github.com/login/oauth/authorize", com.AuthorizationEndpoint);
        Assert.Equal("https://github.com/login/oauth/access_token", com.TokenEndpoint);
        Assert.Equal("https://api.github.com/user", com.UserEndpoint);
        Assert.Equal("https://api.github.com/user/emails", com.UserEmailsEndpoint);
        // The key github.com accounts have always had: the bare numeric id.
        Assert.Equal("12345", com.Subject(12345));
    }

    [Fact]
    public void An_enterprise_server_has_its_own_endpoints_and_keys_users_by_server_and_id()
    {
        var ghe = GitHubServer.For("https://ghe.corp.test/");
        Assert.False(ghe.IsGitHubCom);
        Assert.Equal("https://ghe.corp.test/login/oauth/authorize", ghe.AuthorizationEndpoint);
        Assert.Equal("https://ghe.corp.test/login/oauth/access_token", ghe.TokenEndpoint);
        Assert.Equal("https://ghe.corp.test/api/v3/user", ghe.UserEndpoint);
        Assert.Equal("https://ghe.corp.test/api/v3/user/emails", ghe.UserEmailsEndpoint);

        // The same number on two servers is two people, and never github.com's key.
        Assert.Equal("https://ghe.corp.test#12345", ghe.Subject(12345));
        Assert.NotEqual(ghe.Subject(12345), GitHubServer.For("https://ghe-b.corp.test").Subject(12345));
        Assert.NotEqual(ghe.Subject(12345), GitHubServer.GitHubCom.Subject(12345));
    }

    [Theory]
    [InlineData("https://ghe.corp.test", null, "https://ghe.corp.test")]
    [InlineData(" HTTPS://GHE.Corp.Test/ ", null, "https://ghe.corp.test")]
    [InlineData("https://corp.test/github", null, "https://corp.test/github")]
    [InlineData("http://ghe.corp.test", "has to be https", null)]
    [InlineData("https://github.com", "blank for github.com", null)]
    [InlineData("https://www.github.com/", "blank for github.com", null)]
    [InlineData("https://api.github.com", "blank for github.com", null)]
    [InlineData("", "GitHub Enterprise Server address is required", null)]
    [InlineData("https://ghe.corp.test/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "longer than 200", null)]
    public void An_enterprise_sign_in_address_is_https_and_not_github_com(string input, string? error, string? expected)
    {
        var result = GitHubServer.NormalizeEnterpriseBase(input, out var normalized);
        if (error is null)
        {
            Assert.Null(result);
            Assert.Equal(expected, normalized);
        }
        else
        {
            Assert.Contains(error, result, StringComparison.Ordinal);
        }
    }
}
