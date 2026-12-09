using Tamp.Findings.Domain.Code;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Build.Adapters;

// TFND-276: reads the flagged lines of a SARIF result out of the checked-out
// tree, for scanners whose SARIF carries no region.snippet (Roslyn, ReSharper,
// ESLint). Without a snippet a finding is hashed on its line number, so every
// edit above it mints a new identity, and the UI has nothing to show but a
// path and a number.
//
// Pure System.IO over Domain's SourceExcerpt, with no Tamp.Sarif types, so the
// Api and Integration test projects can compile it in directly.
//
// TODO(TAM-296): Tamp.Sarif should offer "enrich snippets from source" as a
// general option on load; when it does, this reader and its call site in
// SarifIngestMapper go, and the context window rides on the same option.
public sealed class SourceSnippetReader
{
    // A file bigger than this is not read. The largest hand-written file in
    // this repo is well under 200 KB; anything past 1 MB is generated or data,
    // and is read once per finding batch, not once per finding, but still.
    public const long MaxFileBytes = 1024 * 1024;

    private readonly string _root;
    private readonly Dictionary<string, string[]?> _cache = new(StringComparer.Ordinal);

    public SourceSnippetReader(string repoRoot)
    {
        _root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(repoRoot));
    }

    public sealed record Excerpt(string RelativePath, string Snippet, CodeExcerpt Context);

    /// <summary>
    /// Whether a finding's lines may be read at all.
    ///
    /// Not for secrets: a secret finding's lines ARE the secret, and findings never stores one. Not for
    /// dynamic scanners: their location is a URL. Not for dependency CVEs: they are identified by package,
    /// and a lockfile line is neither useful context nor worth re-keying them for.
    /// </summary>
    public static bool AppliesTo(ScannerKind scanner, string? subCategory) =>
        !ScannerKinds.IsDynamic(scanner)
        && scanner is not (ScannerKind.TruffleHog or ScannerKind.OsvScanner)
        && subCategory is not ("secret" or "vulnerability");

    /// <summary>
    /// The flagged lines and their context, plus the file's path relative to the repo root; or null when
    /// the location is not a readable text file inside the repo.
    /// </summary>
    public Excerpt? Read(string? artifactUri, int? startLine, int? endLine)
    {
        if (startLine is not { } start || start < 1) return null;
        var full = Resolve(artifactUri);
        if (full is null) return null;

        var lines = Lines(full);
        if (lines is null) return null;

        var snippet = SourceExcerpt.Snippet(lines, start, endLine);
        var context = SourceExcerpt.Context(lines, start, endLine);
        if (snippet is null || context is null) return null;

        return new Excerpt(Path.GetRelativePath(_root, full).Replace('\\', '/'), snippet, context);
    }

    /// <summary>
    /// The absolute path a SARIF artifact URI names, or null when it names nothing under the repo root.
    /// Accepts "file:///abs/path" and repo-relative "src/Foo.cs" (uriBaseId %SRCROOT% is the root here).
    /// </summary>
    public string? Resolve(string? artifactUri)
    {
        if (string.IsNullOrWhiteSpace(artifactUri)) return null;

        string candidate;
        try
        {
            if (Uri.TryCreate(artifactUri, UriKind.Absolute, out var uri))
            {
                // Only file URIs. An http(s) location is a DAST target, not a file,
                // and must never be turned into a path by accident.
                if (!uri.IsFile) return null;
                candidate = uri.LocalPath;
            }
            else
            {
                candidate = Path.Combine(_root, Uri.UnescapeDataString(artifactUri));
            }
            candidate = Path.GetFullPath(candidate);
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException or UriFormatException)
        {
            return null;
        }

        // Never outside the checkout: a scanner's "../../etc/passwd" or an absolute
        // path from another machine must not be read, let alone shipped to the server.
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!candidate.StartsWith(_root + Path.DirectorySeparatorChar, comparison)) return null;
        return candidate;
    }

    private string[]? Lines(string full)
    {
        if (_cache.TryGetValue(full, out var cached)) return cached;
        var lines = Load(full);
        _cache[full] = lines;
        return lines;
    }

    private static string[]? Load(string full)
    {
        try
        {
            var info = new FileInfo(full);
            // A link can point anywhere, which defeats the root check above.
            if (!info.Exists || info.LinkTarget is not null || info.Length > MaxFileBytes) return null;

            var bytes = File.ReadAllBytes(full);
            // A NUL in the first 8 KB is the usual binary sniff (git uses the same one).
            if (Array.IndexOf(bytes, (byte)0, 0, (int)Math.Min(bytes.Length, 8192)) >= 0) return null;

            using var reader = new StreamReader(new MemoryStream(bytes), detectEncodingFromByteOrderMarks: true);
            return SourceExcerpt.SplitLines(reader.ReadToEnd());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
