using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Api.Ingest;

// TFND-297: the ?ciRunUrl= a build-run poster supplies to link a run to its CI run. It is caller-supplied and
// ends up as an href on the build history page, so it is checked, never trusted: an absolute https URL with a
// host, at most BuildRun.MaxCiRunUrlLength characters, no whitespace or control characters. A bad value is a
// 400 with the reason, never silently dropped (a poster must not believe it linked a run it did not).
//
// TFND-307: plain http is accepted too, but ONLY when the URL's origin (scheme, host, port) is an enabled
// registered source host's — an air-gapped Forgejo at http://git.home.local is a real CI server, and the
// source-host registry is the instance's allowlist of such servers (ADR 0020). Nothing else changed: every
// other refusal, and its message, is as it was.
public static class CiRunUrlValidator
{
    /// <summary>
    /// Null when <paramref name="url"/> is absent or acceptable; otherwise why it was refused.
    /// <paramref name="registeredHttpOrigins"/>: the origins (<see cref="SourceHostUrl.Origin"/>) for which
    /// plain http is allowed. None by default, which is TFND-297's https-only rule exactly.
    /// </summary>
    public static string? Validate(string? url, IReadOnlyCollection<string>? registeredHttpOrigins = null)
    {
        if (url is null) return null;
        if (url.Length == 0) return "ciRunUrl is empty: omit it, or send the CI run's https URL";
        if (url.Length > BuildRun.MaxCiRunUrlLength)
            return $"ciRunUrl is {url.Length} characters; at most {BuildRun.MaxCiRunUrlLength} are accepted";
        if (url.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return "ciRunUrl must not contain whitespace or control characters";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return "ciRunUrl must be an absolute URL (https://…)";
        var registeredHttp = uri.Scheme == Uri.UriSchemeHttp && !string.IsNullOrEmpty(uri.Host)
            && registeredHttpOrigins is not null && registeredHttpOrigins.Contains(SourceHostUrl.Origin(uri));
        if (uri.Scheme != Uri.UriSchemeHttps && !registeredHttp)
            return $"ciRunUrl must use https, not {uri.Scheme}";
        if (string.IsNullOrEmpty(uri.Host))
            return "ciRunUrl has no host";
        return null;
    }

    /// <summary>
    /// <see cref="Validate"/> against this instance's registry. The registry is read only when the URL is
    /// plain http — the one case it can change the answer — so an https post costs no query.
    /// </summary>
    public static async Task<string?> ValidateAsync(string? url, FindingsDbContext db, CancellationToken ct)
    {
        if (url is null || !url.StartsWith("http:", StringComparison.OrdinalIgnoreCase)) return Validate(url);
        var origins = await db.SourceHosts.AsNoTracking()
            .Where(h => h.Enabled)
            .Select(h => h.WebBaseUrl)
            .ToListAsync(ct);
        return Validate(url, origins
            .Select(b => Uri.TryCreate(b, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttp ? SourceHostUrl.Origin(u) : null)
            .OfType<string>()
            .ToHashSet(StringComparer.Ordinal));
    }
}
