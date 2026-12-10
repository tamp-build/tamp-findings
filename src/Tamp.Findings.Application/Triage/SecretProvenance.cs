using System.Text.Json;

namespace Tamp.Findings.Application.Triage;

/// <summary>
/// Where a secret finding came from, as the scanner reported it (TFND-278 addendum).
///
/// TruffleHog's ingest mapper records <c>{"mode":"git"|"filesystem","commit":"…"}</c>
/// in <c>Finding.Source</c>. The distinction matters for reading the line number:
/// in git-history mode the line is where the secret sat in the commit that
/// INTRODUCED it, not in the scanned commit, so the permalink has to point at that
/// commit. Never anything secret here — the mapper writes location only.
/// </summary>
public static class SecretProvenance
{
    public readonly record struct Provenance(string? Mode, string? Commit);

    public static Provenance Parse(string? source)
    {
        if (string.IsNullOrWhiteSpace(source) || source[0] != '{') return default;
        try
        {
            using var doc = JsonDocument.Parse(source);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return default;
            return new Provenance(Str(root, "mode"), Str(root, "commit"));
        }
        catch (JsonException)
        {
            return default;
        }

        static string? Str(JsonElement e, string name) =>
            e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s
                ? s : null;
    }

    /// <summary>
    /// A link to the file at the given commit, built by the same rules as the SAST code view
    /// (FindingCodeQuery.Permalink, TFND-276) — null when there is no repository mapped, no commit,
    /// or no path relative to the repository root.
    ///
    /// Secret paths are not made repo-relative by the build (it never reads secret files), so an
    /// absolute path is made relative by the host's runner roots (TFND-307): the checkout directories
    /// its CI writes. Before TFND-307 only a GitHub runner's /home/runner/work/{repo}/{repo}/ was
    /// known; github.com's seeded root is exactly that one, so its links are unchanged. Any other
    /// absolute path stays unlinked.
    /// </summary>
    public static string? Permalink(Domain.SourceHosts.SourceRepository? source, string? commit, string? filePath, int? line) =>
        source is null || filePath is null || source.RepoRelative(filePath) is not { } rel
            ? null
            : Code.FindingCodeQuery.Permalink(source, commit, rel, line ?? 0, line ?? 0);
}
