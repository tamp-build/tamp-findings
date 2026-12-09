namespace Tamp.Findings.Domain.Values;

/// <summary>
/// Comparing a finding's file path with a path recorded somewhere else — a suppression, a coverage
/// report's source file.
///
/// SARIF emitters disagree on whether a location is a URI ("file:///C:/repos/x/src/Foo.cs",
/// "file:///home/runner/work/x/x/src/Foo.cs") or a repo-relative path ("src/Foo.cs"), and a coverage
/// report records the relative one. So both sides are normalised and a whole-segment suffix match is
/// accepted: "src/Foo.cs" matches ".../x/src/Foo.cs" but not ".../x/src/BigFoo.cs".
/// </summary>
public static class RepoPath
{
    public static string Normalize(string path)
    {
        var s = path.Replace('\\', '/');
        if (s.StartsWith("file:///", StringComparison.OrdinalIgnoreCase)) s = s[8..];
        else if (s.StartsWith("file://", StringComparison.OrdinalIgnoreCase)) s = s[7..];
        return s.Trim('/');
    }

    public static bool Matches(string? a, string? b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
        var x = Normalize(a);
        var y = Normalize(b);
        if (x == y) return true;
        return y.EndsWith("/" + x, StringComparison.Ordinal) || x.EndsWith("/" + y, StringComparison.Ordinal);
    }

    /// <summary>
    /// The candidate that names the same file as <paramref name="path"/>, preferring the longest — so
    /// "src/Api/Program.cs" wins over a bare "Program.cs" when a report holds both.
    /// </summary>
    public static string? BestMatch(string? path, IEnumerable<string> candidates)
    {
        if (string.IsNullOrEmpty(path)) return null;
        return candidates
            .Where(c => Matches(c, path))
            .OrderByDescending(c => Normalize(c).Length)
            .FirstOrDefault();
    }

    /// <summary>True when the path is already repo-relative (no scheme, no drive, no leading slash).</summary>
    public static bool IsRelative(string path)
    {
        var s = path.Replace('\\', '/');
        return !s.StartsWith('/')
            && !s.Contains("://", StringComparison.Ordinal)
            && !(s.Length >= 2 && s[1] == ':');
    }
}
