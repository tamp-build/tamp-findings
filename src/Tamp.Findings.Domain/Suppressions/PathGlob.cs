using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Suppressions;

/// <summary>
/// The path half of a suppression-set entry (TFND-314): a glob matched against a finding's
/// repo-relative path. The full semantics, with examples, are in docs/SUPPRESSION-SETS.md; in short:
///
/// <list type="bullet">
///   <item><c>*</c> — any run of characters within one path segment (never a <c>/</c>).</item>
///   <item><c>?</c> — exactly one character, not <c>/</c>.</item>
///   <item><c>**</c> — zero or more whole segments. Only as a segment of its own
///   (<c>**/x</c>, <c>a/**/x</c>, <c>a/**</c>), never inside one and never inside braces.</item>
///   <item><c>{a,b}</c> — either alternative; may nest and may contain <c>/</c>.</item>
///   <item>Everything else is literal, including <c>[</c> and <c>]</c> (Next.js route files are
///   named <c>[id].tsx</c>; a character class would make those unmatchable).</item>
///   <item><c>/</c> separators, case-sensitive, matched against the WHOLE path.</item>
/// </list>
///
/// Written here rather than taken from a package: the candidates (FileSystemGlobbing, DotNet.Glob)
/// either lack brace alternation or match against a file system rather than a string, and the
/// rule that makes a glob acceptable at all — <see cref="TooBroad"/> — has to be ours regardless.
/// It compiles to a <see cref="RegexOptions.NonBacktracking"/> regex, so a pattern an
/// administrator typed cannot cost exponential time against a path a scanner sent.
/// </summary>
public sealed class PathGlob
{
    public const int MaxLength = 512;

    private static readonly ConcurrentDictionary<string, PathGlob?> Cache = new(StringComparer.Ordinal);
    private const int CacheLimit = 4096;

    private readonly Regex _regex;

    private PathGlob(string pattern, Regex regex)
    {
        Pattern = pattern;
        _regex = regex;
    }

    public string Pattern { get; }

    /// <summary>Null when <paramref name="pattern"/> is an acceptable entry glob; otherwise why not.</summary>
    public static string? Validate(string? pattern) => TryParse(pattern, out _, out var error) ? null : error;

    public static bool TryParse(string? pattern, out PathGlob? glob, out string? error)
    {
        glob = null;
        error = Check(pattern);
        if (error is not null) return false;
        glob = new PathGlob(pattern!, new Regex(
            "^" + Translate(pattern!) + "$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
            TimeSpan.FromSeconds(1)));
        return true;
    }

    /// <summary>
    /// The compiled glob for a stored pattern, or null when it is not valid. Cached: the matcher
    /// asks for the same few patterns for every finding of every ingest. A stored pattern that
    /// fails validation (one written before a rule tightened) matches nothing — it never throws in
    /// the middle of an ingest, and it never widens.
    /// </summary>
    public static PathGlob? Get(string pattern)
    {
        if (Cache.TryGetValue(pattern, out var hit)) return hit;
        var parsed = TryParse(pattern, out var glob, out _) ? glob : null;
        if (Cache.Count < CacheLimit) Cache[pattern] = parsed;
        return parsed;
    }

    /// <summary>Whether a repo-relative path (forward slashes, no leading slash) matches.</summary>
    public bool IsMatch(string repoRelativePath) => _regex.IsMatch(repoRelativePath);

    /// <summary>
    /// Whether a finding's path, as the scanner reported it, matches.
    ///
    /// A relative path is normalised (backslashes, a leading <c>./</c>) and matched whole. An
    /// absolute one — <c>file:///home/runner/work/app/app/src/x.ts</c> — carries a checkout
    /// directory findings cannot know, so the glob may match any whole-segment SUFFIX of it. That
    /// is the same suffix rule a RuleOnFile suppression has always used (<see cref="RepoPath"/>),
    /// and the only reading under which the same entry works for every runner.
    /// </summary>
    public bool MatchesFindingPath(string? findingPath)
    {
        if (string.IsNullOrWhiteSpace(findingPath)) return false;
        var absolute = !RepoPath.IsRelative(findingPath);
        var p = RepoPath.Normalize(findingPath);
        while (p.StartsWith("./", StringComparison.Ordinal)) p = p[2..];
        if (p.Length == 0) return false;
        if (!absolute) return IsMatch(p);

        for (var start = 0; ;)
        {
            if (IsMatch(p[start..])) return true;
            var next = p.IndexOf('/', start);
            if (next < 0) return false;
            start = next + 1;
        }
    }

    public override string ToString() => Pattern;

    // ---- Validation ----------------------------------------------------------------------------

    private static string? Check(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return "Every entry needs a path glob — a set has no rule-everywhere entries.";
        if (pattern.Length > MaxLength) return $"A path glob is longer than {MaxLength} characters.";
        if (pattern != pattern.Trim()) return "A path glob must not start or end with whitespace.";
        if (pattern.Any(char.IsControl)) return "A path glob must not contain control characters.";
        if (pattern.Contains('\\')) return $"Use / as the separator, not \\: {pattern}";
        if (pattern.StartsWith('/')) return $"A path glob is repo-relative, so it must not start with /: {pattern}";
        if (pattern.EndsWith('/')) return $"A path glob names files, so it must not end with /. Use {pattern}** for everything beneath a directory.";

        var depth = 0;
        foreach (var c in pattern)
        {
            if (c == '{') depth++;
            else if (c == '}' && --depth < 0) return $"A '}}' has no matching '{{': {pattern}";
        }
        if (depth != 0) return $"A '{{' is never closed: {pattern}";

        var segments = SplitTopLevel(pattern);
        foreach (var s in segments)
        {
            if (s.Length == 0) return $"A path glob must not contain an empty segment (//): {pattern}";
            if (s is "." or "..") return $"A path glob must not contain . or .. segments: {pattern}";
            if (s.Contains("**", StringComparison.Ordinal) && s != "**")
                return s.Contains('{')
                    ? $"** cannot be used inside {{…}}: {pattern}"
                    : $"** must be a whole path segment (e.g. src/**/x.ts), not part of one: {pattern}";
        }

        if (TooBroad(segments))
            return $"'{pattern}' names no directory or file — it would match every file (of that type) in the "
                   + "repository, which is a rule-everywhere entry. Sets do not allow those: name a directory "
                   + "(src/legacy/**/*.ts) or a file (**/celebration.ts).";

        return null;
    }

    /// <summary>
    /// The no-rule-everywhere rule (ADR 0021): a glob must NAME something. Either a directory
    /// segment carries a literal character, or the file name's stem does — its extension alone
    /// does not count, because <c>**/*.ts</c> for a TypeScript rule is that rule everywhere.
    ///
    /// <c>**/celebration.ts</c>, <c>cardfx/src/{sounds,ticks}.ts</c>, <c>src/**</c> and
    /// <c>**/*.test.ts</c> pass; <c>**</c>, <c>*</c>, <c>**/*</c>, <c>**/*.ts</c> and
    /// <c>*/*.{ts,js}</c> do not.
    /// </summary>
    private static bool TooBroad(IReadOnlyList<string> segments)
    {
        for (var i = 0; i < segments.Count - 1; i++)
            if (HasLiteral(segments[i])) return false;

        var last = segments[^1];
        var dot = LastTopLevelDot(last);
        var stem = dot > 0 ? last[..dot] : last;
        return !HasLiteral(stem);
    }

    private static bool HasLiteral(string segment) => segment.Any(c => c is not ('*' or '?' or '{' or '}' or ','));

    private static int LastTopLevelDot(string segment)
    {
        var depth = 0;
        var found = -1;
        for (var i = 0; i < segment.Length; i++)
        {
            var c = segment[i];
            if (c == '{') depth++;
            else if (c == '}') depth--;
            else if (c == '.' && depth == 0) found = i;
        }
        return found;
    }

    /// <summary>Split on the '/' characters outside braces — a brace may hold a path of its own.</summary>
    private static List<string> SplitTopLevel(string pattern)
    {
        var parts = new List<string>();
        var depth = 0;
        var start = 0;
        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            if (c == '{') depth++;
            else if (c == '}') depth--;
            else if (c == '/' && depth == 0)
            {
                parts.Add(pattern[start..i]);
                start = i + 1;
            }
        }
        parts.Add(pattern[start..]);
        return parts;
    }

    // ---- Translation ---------------------------------------------------------------------------

    private static string Translate(string pattern)
    {
        var sb = new StringBuilder();
        var depth = 0;
        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            var segmentStart = i == 0 || pattern[i - 1] == '/';
            if (c == '*' && depth == 0 && segmentStart && i + 1 < pattern.Length && pattern[i + 1] == '*')
            {
                // Validation guarantees a whole segment: "**" followed by '/' or the end.
                if (i + 2 < pattern.Length)
                {
                    sb.Append("(?:[^/]+/)*");   // "**/": zero or more whole directories
                    i += 2;                     // skip the second '*' and the '/'
                }
                else
                {
                    sb.Append(".+");            // trailing "/**": everything beneath
                    i += 1;
                }
                continue;
            }

            switch (c)
            {
                case '*': sb.Append("[^/]*"); break;
                case '?': sb.Append("[^/]"); break;
                case '{': sb.Append("(?:"); depth++; break;
                case '}': sb.Append(')'); depth--; break;
                case ',' when depth > 0: sb.Append('|'); break;
                default: sb.Append(Regex.Escape(c.ToString())); break;
            }
        }
        return sb.ToString();
    }
}
