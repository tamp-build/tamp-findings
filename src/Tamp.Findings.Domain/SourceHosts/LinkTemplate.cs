using System.Globalization;
using System.Text.RegularExpressions;

namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// The Generic kind's URL templates (TFND-307): an operator spells a link for a server findings has no
/// built-in knowledge of, e.g. <c>https://git.example/{repo}/tree/{sha}/{path}#n{line}</c>.
///
/// Placeholders: <c>{repo}</c>, <c>{sha}</c>, <c>{path}</c>, <c>{line}</c>, <c>{endLine}</c>,
/// <c>{from}</c>, <c>{to}</c>. Every value is escaped as it goes in — <c>{repo}</c> and <c>{path}</c>
/// segment by segment so their slashes survive, the rest whole — so a file called
/// <c>a b#c.cs</c> cannot end a URL early or inject a fragment. A placeholder with no value (no line
/// known) expands to nothing.
///
/// A template is refused unless it expands to an absolute http(s) URL on the host's own origin: the
/// registry is the outbound allowlist (ADR 0020), so a template must not be a way to link elsewhere.
/// </summary>
public static partial class LinkTemplate
{
    public sealed record Values(
        string? Repo, string? Sha, string? Path, int? Line, int? EndLine, string? From, string? To);

    public enum Kind { File, Commit, Compare }

    /// <summary>The placeholders each template may use. Anything else is a typo, refused at save.</summary>
    public static IReadOnlyList<string> Allowed(Kind kind) => kind switch
    {
        Kind.File => ["repo", "sha", "path", "line", "endLine"],
        Kind.Commit => ["repo", "sha"],
        _ => ["repo", "from", "to"],
    };

    [GeneratedRegex(@"\{([A-Za-z]+)\}")]
    private static partial Regex Placeholder();

    public static string Expand(string template, Values v) =>
        Placeholder().Replace(template, m => m.Groups[1].Value switch
        {
            "repo" => v.Repo is null ? "" : SourceHostLinks.EscPath(v.Repo),
            "path" => v.Path is null ? "" : SourceHostLinks.EscPath(v.Path),
            "sha" => v.Sha is null ? "" : SourceHostLinks.Esc(v.Sha),
            "from" => v.From is null ? "" : SourceHostLinks.Esc(v.From),
            "to" => v.To is null ? "" : SourceHostLinks.Esc(v.To),
            "line" => v.Line?.ToString(CultureInfo.InvariantCulture) ?? "",
            "endLine" => v.EndLine?.ToString(CultureInfo.InvariantCulture) ?? "",
            _ => m.Value,
        });

    /// <summary>Null when <paramref name="template"/> is acceptable for a host at <paramref name="webBaseUrl"/>; otherwise why not.</summary>
    public static string? Validate(string template, Kind kind, string webBaseUrl)
    {
        var name = kind.ToString().ToLowerInvariant();
        if (template.Length > SourceHostUrl.MaxTemplateLength)
            return $"The {name} template is longer than {SourceHostUrl.MaxTemplateLength} characters.";
        if (template.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return $"The {name} template must not contain spaces or control characters.";

        var allowed = Allowed(kind);
        var unknown = Placeholder().Matches(template).Select(m => m.Groups[1].Value)
            .FirstOrDefault(p => !allowed.Contains(p));
        if (unknown is not null)
            return $"The {name} template uses {{{unknown}}}; it may use only "
                   + string.Join(", ", allowed.Select(a => "{" + a + "}")) + ".";

        // Expand with sample values and judge the result as the link it would be.
        var sample = Expand(template, new Values("group/repo", "0123abcd", "src/file.cs", 10, 20, "0123abcd", "4567ef01"));
        if (!Uri.TryCreate(sample, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return $"The {name} template must be an absolute http or https URL.";
        if (!Uri.TryCreate(webBaseUrl, UriKind.Absolute, out var host))
            return "Set a valid web address before the templates.";
        if (!SourceHostUrl.SameOrigin(uri, host))
            return $"The {name} template must link to this host ({SourceHostUrl.Origin(host)}), not {SourceHostUrl.Origin(uri)}.";
        return null;
    }
}
