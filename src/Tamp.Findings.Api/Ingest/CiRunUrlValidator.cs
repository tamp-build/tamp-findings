using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Api.Ingest;

// TFND-297: the ?ciRunUrl= a build-run poster supplies to link a run to its CI run. It is caller-supplied and
// ends up as an href on the build history page, so it is checked, never trusted: an absolute https URL with a
// host, at most BuildRun.MaxCiRunUrlLength characters, no whitespace or control characters. A bad value is a
// 400 with the reason, never silently dropped (a poster must not believe it linked a run it did not).
public static class CiRunUrlValidator
{
    /// <summary>Null when <paramref name="url"/> is absent or acceptable; otherwise why it was refused.</summary>
    public static string? Validate(string? url)
    {
        if (url is null) return null;
        if (url.Length == 0) return "ciRunUrl is empty: omit it, or send the CI run's https URL";
        if (url.Length > BuildRun.MaxCiRunUrlLength)
            return $"ciRunUrl is {url.Length} characters; at most {BuildRun.MaxCiRunUrlLength} are accepted";
        if (url.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return "ciRunUrl must not contain whitespace or control characters";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return "ciRunUrl must be an absolute URL (https://…)";
        if (uri.Scheme != Uri.UriSchemeHttps)
            return $"ciRunUrl must use https, not {uri.Scheme}";
        if (string.IsNullOrEmpty(uri.Host))
            return "ciRunUrl has no host";
        return null;
    }
}
