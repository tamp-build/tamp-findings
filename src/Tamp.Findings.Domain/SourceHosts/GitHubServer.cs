namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// The GitHub server a GitHub OAuth sign-in provider talks to (TFND-308): github.com, or a GitHub
/// Enterprise Server under its own address. Pure; the endpoints and the identity key, nothing else.
///
/// <para><b>A GitHub user id is only unique within ONE server.</b> User 1234 on github.com and user 1234
/// on an Enterprise Server are two different people, and nothing about the numbers says so. That is
/// why <see cref="Subject"/> exists: on github.com the account is keyed on the bare id
/// (<c>User.GitHubUserId</c>, as it always has been), and on an Enterprise Server it is keyed on the
/// server's address AND the id, through the per-provider (scheme, subject) pair TFND-111 added for
/// OIDC. The two key spaces cannot meet: an Enterprise sign-in never sets <c>GitHubUserId</c>, and a
/// github.com sign-in never looks at the pair.</para>
/// </summary>
public sealed record GitHubServer
{
    /// <summary>github.com itself — what every provider without an Enterprise address talks to.</summary>
    public static GitHubServer GitHubCom { get; } = new("https://github.com", SourceHostApi.GitHubComApiBase, isGitHubCom: true);

    private GitHubServer(string webBaseUrl, string apiBaseUrl, bool isGitHubCom)
    {
        WebBaseUrl = webBaseUrl;
        ApiBaseUrl = apiBaseUrl;
        IsGitHubCom = isGitHubCom;
    }

    /// <summary>The browser root, no trailing slash: where the user is sent to authorise.</summary>
    public string WebBaseUrl { get; }

    /// <summary>The REST root, with a trailing slash: where the profile is read.</summary>
    public string ApiBaseUrl { get; }

    public bool IsGitHubCom { get; }

    /// <summary>
    /// The server for a provider's stored Enterprise address: github.com when it has none. The address
    /// is expected to be one <see cref="NormalizeEnterpriseBase"/> accepted; the API root is derived as
    /// <c>{web}/api/v3/</c>, GitHub Enterprise Server's documented shape.
    /// </summary>
    public static GitHubServer For(string? enterpriseWebBaseUrl) =>
        string.IsNullOrWhiteSpace(enterpriseWebBaseUrl)
            ? GitHubCom
            : new GitHubServer(
                enterpriseWebBaseUrl.Trim().TrimEnd('/'),
                SourceHostApi.DefaultFor(SourceHostKind.GitHubEnterprise, enterpriseWebBaseUrl.Trim())!,
                isGitHubCom: false);

    public string AuthorizationEndpoint => $"{WebBaseUrl}/login/oauth/authorize";
    public string TokenEndpoint => $"{WebBaseUrl}/login/oauth/access_token";
    public string UserEndpoint => $"{ApiBaseUrl}user";
    public string UserEmailsEndpoint => $"{ApiBaseUrl}user/emails";

    /// <summary>
    /// The stable identity key for a user of this server. On github.com, the bare numeric id — the
    /// value <c>User.GitHubUserId</c> has always held. On an Enterprise Server, the server's address and
    /// the id, so the same number on two servers — or on a server that later replaced the one a
    /// provider first pointed at — is never the same account.
    /// </summary>
    public string Subject(long gitHubUserId) =>
        IsGitHubCom ? gitHubUserId.ToString(System.Globalization.CultureInfo.InvariantCulture)
                    : $"{WebBaseUrl}#{gitHubUserId.ToString(System.Globalization.CultureInfo.InvariantCulture)}";

    /// <summary>
    /// Validate an Enterprise Server address for SIGN-IN. Stricter than a source host's web address in
    /// one way: https only. An OAuth client secret and the user's access token cross this connection,
    /// and the OIDC authority rule (TFND-111) already refuses http for the same reason. github.com
    /// itself is refused — it is what a blank address means, and accepting it here would file
    /// github.com users under the Enterprise key and split every account in two.
    /// </summary>
    public const int MaxEnterpriseBaseLength = 200;

    public static string? NormalizeEnterpriseBase(string? input, out string normalized)
    {
        normalized = "";
        if (SourceHostUrl.NormalizeBase(input, out var web, "GitHub Enterprise Server address") is { } error) return error;
        var uri = new Uri(web);
        if (uri.Scheme != Uri.UriSchemeHttps)
            return "The GitHub Enterprise Server address has to be https: the client secret and the user's "
                 + "access token cross that connection.";
        if (uri.Host is "github.com" or "www.github.com" or "api.github.com")
            return "Leave the Enterprise Server address blank for github.com.";
        // The address is part of every user's identity key (Subject), which is stored in a 256-character
        // column beside a numeric id of up to 20 digits.
        if (web.Length > MaxEnterpriseBaseLength)
            return $"The GitHub Enterprise Server address is longer than {MaxEnterpriseBaseLength} characters.";
        normalized = web;
        return null;
    }
}
