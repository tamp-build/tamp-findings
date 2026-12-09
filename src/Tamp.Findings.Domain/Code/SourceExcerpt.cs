namespace Tamp.Findings.Domain.Code;

/// <summary>A run of source lines and the line number the first one sits on.</summary>
public sealed record CodeExcerpt(int FirstLine, string Text);

/// <summary>
/// Cutting the flagged lines, and a little context around them, out of a source file (TFND-276).
///
/// One implementation for both ends: the build slices the checked-out file at ingest, and the server
/// slices a coverage report's stored copy of the same file at display time. If the two cut differently
/// the snippet would not match what is shown, and — worse — the snippet is hashed into the finding's
/// identity, so any drift in how it is cut is a re-key of every finding.
///
/// Whole lines, not the region's columns: Roslyn's region is usually one identifier, which reads as
/// nothing on its own and, hashed, would let two different statements with the same identifier collide.
/// </summary>
public static class SourceExcerpt
{
    /// <summary>Lines either side of the flagged region shown as context.</summary>
    public const int ContextRadius = 3;

    /// <summary>
    /// A region longer than this is cut. The cut is deterministic, so identity survives it; a whole
    /// method flagged by a complexity rule should not put the whole method into a hash and a row.
    /// </summary>
    public const int MaxSnippetLines = 20;

    /// <summary>Per-line clip. Minified or generated files can carry a single 100 KB line.</summary>
    public const int MaxLineChars = 400;

    public static string[] SplitLines(string text) => text.Replace("\r\n", "\n").Split('\n');

    /// <summary>
    /// The flagged lines, startLine..endLine inclusive (1-based), or null when the region is not in the file.
    /// </summary>
    public static string? Snippet(IReadOnlyList<string> lines, int startLine, int? endLine)
    {
        if (startLine < 1 || startLine > lines.Count) return null;
        var last = Math.Min(LastLine(startLine, endLine), lines.Count);
        var text = Join(lines, startLine, last);
        return string.IsNullOrWhiteSpace(text) ? null : text;
    }

    /// <summary>The flagged lines plus <paramref name="radius"/> lines either side, clamped to the file.</summary>
    public static CodeExcerpt? Context(IReadOnlyList<string> lines, int startLine, int? endLine, int radius = ContextRadius)
    {
        if (startLine < 1 || startLine > lines.Count) return null;
        radius = Math.Clamp(radius, 0, 50);
        var first = Math.Max(1, startLine - radius);
        var last = Math.Min(lines.Count, LastLine(startLine, endLine) + radius);
        return new CodeExcerpt(first, Join(lines, first, last));
    }

    // The region's end, defaulting to its start and capped at MaxSnippetLines. An end before the start
    // (seen from tools that report endLine 0 for "unknown") is treated as a one-line region.
    private static int LastLine(int startLine, int? endLine)
    {
        var end = endLine is { } e && e >= startLine ? e : startLine;
        return Math.Min(end, startLine + MaxSnippetLines - 1);
    }

    private static string Join(IReadOnlyList<string> lines, int first, int last)
    {
        var parts = new string[last - first + 1];
        for (var i = first; i <= last; i++)
        {
            var line = lines[i - 1];
            parts[i - first] = line.Length <= MaxLineChars ? line : line[..MaxLineChars] + "…";
        }
        return string.Join('\n', parts);
    }
}
