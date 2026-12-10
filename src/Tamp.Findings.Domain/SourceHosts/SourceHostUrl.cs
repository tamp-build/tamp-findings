namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// URL rules shared by the host registry, the project repository field and the CI-run-link check
/// (TFND-307). Pure; nothing here makes a request.
/// </summary>
public static class SourceHostUrl
{
    public const int MaxBaseLength = 512;
    public const int MaxTemplateLength = 1024;

    /// <summary>
    /// A host's browser root as it is stored: absolute http(s), a host, no user info, no query or
    /// fragment, no trailing slash. A path is allowed — Azure DevOps Server lives under
    /// <c>/tfs</c>, a GitLab can live under <c>/gitlab</c>. Null error = <paramref name="normalized"/> is set.
    /// </summary>
    public static string? NormalizeBase(string? input, out string normalized) =>
        NormalizeBase(input, out normalized, "web address");

    /// <summary>
    /// <see cref="NormalizeBase(string?, out string)"/> with the field named in every message, so the API
    /// address (TFND-308) and the sign-in server are refused in their own words.
    /// </summary>
    public static string? NormalizeBase(string? input, out string normalized, string label)
    {
        normalized = "";
        var s = input?.Trim();
        if (string.IsNullOrEmpty(s)) return $"The {label} is required, e.g. https://git.example.com.";
        if (s.Length > MaxBaseLength) return $"The {label} is longer than {MaxBaseLength} characters.";
        if (s.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return $"The {label} must not contain spaces or control characters.";
        if (!Uri.TryCreate(s, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            || string.IsNullOrEmpty(uri.Host))
            return $"The {label} must be an absolute http or https URL, e.g. https://git.example.com.";
        if (uri.UserInfo.Length > 0)
            return $"The {label} must not carry a user name or password.";
        if (uri.Query.Length > 0 || uri.Fragment.Length > 0)
            return $"The {label} must not have a query string or a fragment.";

        normalized = Origin(uri) + uri.AbsolutePath.TrimEnd('/');
        return null;
    }

    /// <summary>scheme://host[:port], lower-cased, the default port omitted — how two URLs are compared for "same server".</summary>
    public static string Origin(Uri uri) =>
        $"{uri.Scheme.ToLowerInvariant()}://{uri.Host.ToLowerInvariant()}{(uri.IsDefaultPort ? "" : ":" + uri.Port)}";

    public static bool SameOrigin(Uri a, Uri b) => string.Equals(Origin(a), Origin(b), StringComparison.Ordinal);

    /// <summary>
    /// Which of <paramref name="bases"/> a pasted URL lives under, by the LONGEST matching base — so a
    /// GitLab registered at <c>https://example.com/gitlab</c> wins over a Forgejo at
    /// <c>https://example.com</c> for a URL under /gitlab. A base matches on a whole path segment:
    /// <c>https://example.com/git</c> does not match <c>https://example.com/github/x</c>.
    ///
    /// Returns the match and the URL's path segments after the base (unescaped, empty ones dropped,
    /// query and fragment ignored), or null when <paramref name="url"/> is not an absolute http(s) URL
    /// under any of them.
    /// </summary>
    public static (T Match, IReadOnlyList<string> Remainder)? Resolve<T>(string url, IEnumerable<(T Item, string WebBaseUrl)> bases)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return null;

        var origin = Origin(uri);
        var path = uri.AbsolutePath.TrimEnd('/');

        (T Item, int Length)? best = null;
        foreach (var (item, webBase) in bases)
        {
            if (!Uri.TryCreate(webBase, UriKind.Absolute, out var b) || Origin(b) != origin) continue;
            var basePath = b.AbsolutePath.TrimEnd('/');
            var under = basePath.Length == 0
                || path.Equals(basePath, StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(basePath + "/", StringComparison.OrdinalIgnoreCase);
            if (under && (best is null || basePath.Length > best.Value.Length))
                best = (item, basePath.Length);
        }
        if (best is not { } hit) return null;

        var rest = path[hit.Length..]
            .Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Select(Uri.UnescapeDataString)
            .ToArray();
        return (hit.Item, rest);
    }
}
