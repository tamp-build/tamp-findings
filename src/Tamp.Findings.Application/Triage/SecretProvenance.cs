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
    /// A GitHub link to the file at the given commit, built by the same rules as the
    /// SAST code view (FindingCodeQuery.Permalink, TFND-276) — null when there is no
    /// repository mapped, no commit, or no path relative to the repository root.
    /// Secret paths are not made repo-relative by the build (it never reads secret
    /// files), so the one absolute shape whose root is known — a GitHub runner
    /// checkout — is stripped here; any other absolute path stays unlinked.
    /// </summary>
    public static string? Permalink(string? repository, string? commit, string? filePath, int? line) =>
        filePath is null || RepoRelative(filePath) is not { } rel
            ? null
            : Code.FindingCodeQuery.Permalink(repository, commit, rel, line ?? 0, line ?? 0);

    public static string? RepoRelative(string filePath)
    {
        var p = filePath.Replace('\\', '/');
        const string runner = "/home/runner/work/";
        if (p.StartsWith(runner, StringComparison.Ordinal))
        {
            // /home/runner/work/<repo>/<repo>/<rest>
            var parts = p[runner.Length..].Split('/', 3);
            return parts.Length == 3 && parts[2].Length > 0 ? parts[2] : null;
        }
        if (p.StartsWith('/') || (p.Length > 1 && p[1] == ':')) return null;
        return p.StartsWith("./", StringComparison.Ordinal) ? p[2..] : p;
    }
}
