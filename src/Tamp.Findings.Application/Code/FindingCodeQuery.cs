using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Code;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Code;

/// <summary>
/// The code a finding points at, for the finding's detail row (TFND-276; TFND-277's expandable row
/// renders it).
///
/// Three sources, best first:
/// <list type="number">
/// <item>the context the producer captured at ingest (the build reads it from its checkout);</item>
/// <item>the same commit's coverage report, which stores the full text of every covered file — this is
///       what makes the code visible for findings ingested before the build sent any;</item>
/// <item>the snippet alone, when that is all there is.</item>
/// </list>
/// Coverage is matched on the SAME COMMIT, never on "the project's newest build": a newer build's copy of
/// the file is a different file, and lines 40–46 of it are not what the scanner flagged.
///
/// Secret findings get no code at all. Their lines are the secret, and a covered file's stored copy would
/// otherwise hand it back.
/// </summary>
public sealed class FindingCodeQuery(FindingsDbContext db)
{
    /// <summary>
    /// The code for one finding of <paramref name="projectId"/>, or null when there is no such finding in
    /// that project. The caller has already decided the user may see the project; a finding id from
    /// another project answers null rather than trusting the id.
    ///
    /// <paramref name="radius"/> is the context wanted either side of the flagged lines. The build
    /// captures <see cref="SourceExcerpt.ContextRadius"/>; asking for more (the MCP get_finding tool
    /// does) prefers the same commit's coverage copy when it holds the file, which can cut any width.
    /// </summary>
    public async Task<FindingCode?> LoadAsync(
        Guid projectId, Guid findingId, int radius = SourceExcerpt.ContextRadius, CancellationToken ct = default)
    {
        var row = await (
            from f in db.Findings.AsNoTracking()
            join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where f.Id == findingId && cv.ProjectId == projectId
            select new
            {
                f.Scanner, f.SubCategory, f.FilePath, f.Line, f.Snippet, f.CodeContext, f.CodeContextFirstLine,
                CvId = cv.Id, cv.CommitSha, cv.Project!.GitHubRepository,
            }).SingleOrDefaultAsync(ct);
        if (row is null) return null;

        if (row.Scanner == ScannerKind.TruffleHog || row.SubCategory == "secret")
            return new FindingCode(row.FilePath, row.Line, CodeOrigin.Withheld, [], null, row.CommitSha);

        var (flagFrom, flagTo) = FlaggedRange(row.Line, row.Snippet);

        // The repo-relative path: what the finding carries if it is already relative, else whichever
        // covered file it names. Needed for the coverage fallback and for the permalink.
        string? relative = row.FilePath is { } fp && RepoPath.IsRelative(fp) ? RepoPath.Normalize(fp) : null;
        (Guid Id, string Path)? covered = null;
        var wider = radius > SourceExcerpt.ContextRadius;
        var needCoverage = row.FilePath is not null
            && (row.CodeContext is null || wider || (relative is null && row.GitHubRepository is not null));
        if (needCoverage)
        {
            covered = await CoveredFileAsync(projectId, row.CvId, row.CommitSha, row.FilePath!, ct);
            relative ??= covered?.Path;
        }

        var permalink = Permalink(row.GitHubRepository, row.CommitSha, relative, flagFrom, flagTo);
        var path = relative ?? row.FilePath;

        FindingCode? Ingested() =>
            row.CodeContext is { } ctx && row.CodeContextFirstLine is { } first
                ? new FindingCode(path, row.Line, CodeOrigin.Ingested,
                    Number(SourceExcerpt.SplitLines(ctx), first, flagFrom, flagTo), permalink, row.CommitSha)
                : null;

        if (!wider && Ingested() is { } captured) return captured;

        if (covered is { } file && row.Line is { } line)
        {
            var text = await db.CoverageSourceFiles.AsNoTracking()
                .Where(s => s.Id == file.Id).Select(s => s.SourceText).SingleAsync(ct);
            var excerpt = string.IsNullOrEmpty(text)
                ? null
                : SourceExcerpt.Context(SourceExcerpt.SplitLines(text), line, flagTo, radius);
            if (excerpt is not null)
                return new FindingCode(path, row.Line, CodeOrigin.CoverageSource,
                    Number(SourceExcerpt.SplitLines(excerpt.Text), excerpt.FirstLine, flagFrom, flagTo),
                    permalink, row.CommitSha);
        }

        if (Ingested() is { } fallback) return fallback;

        if (row.Snippet is { Length: > 0 } snippet && row.Line is { } snippetLine)
            return new FindingCode(path, row.Line, CodeOrigin.SnippetOnly,
                Number(SourceExcerpt.SplitLines(snippet), snippetLine, flagFrom, flagTo), permalink, row.CommitSha);

        return new FindingCode(path, row.Line, CodeOrigin.None, [], permalink, row.CommitSha);
    }

    /// <summary>
    /// The full text of <paramref name="filePath"/> as a coverage report of <paramref name="commitSha"/>
    /// recorded it, for the explorer's source viewer. Null commit = the project's newest build.
    ///
    /// Same commit, never "any build that covered a file of that name" (the defect TFND-276 found in
    /// the explorer and the MCP context): the flagged line numbers belong to one tree, and another
    /// build's copy of the file puts the marks on the wrong lines. The path is matched the way
    /// findings and coverage disagree about it — a runner-absolute URI against a repo-relative path.
    /// </summary>
    public async Task<string?> CoveredFileTextAsync(
        Guid projectId, string? commitSha, string filePath, CancellationToken ct = default)
    {
        var cv = await db.ComponentVersions.AsNoTracking()
            .Evidenced()   // TFND-299: a usage-only build holds no source
            .Where(v => v.ProjectId == projectId && (commitSha == null || v.CommitSha == commitSha))
            .OrderByDescending(v => v.CreatedAt)
            .Select(v => new { v.Id, v.CommitSha })
            .FirstOrDefaultAsync(ct);
        if (cv is null) return null;

        var file = await CoveredFileAsync(projectId, cv.Id, cv.CommitSha, filePath, ct);
        if (file is null) return null;
        return await db.CoverageSourceFiles.AsNoTracking()
            .Where(s => s.Id == file.Value.Id).Select(s => s.SourceText).SingleAsync(ct);
    }

    // A covered file of the same commit that names the finding's file. Every flavor of the commit is
    // searched: coverage may have been ingested on a different flavor's build than the SAST run.
    private async Task<(Guid Id, string Path)?> CoveredFileAsync(
        Guid projectId, Guid cvId, string? commitSha, string filePath, CancellationToken ct)
    {
        var cvIds = commitSha is null
            ? [cvId]
            : await db.ComponentVersions.AsNoTracking()
                .Where(cv => cv.ProjectId == projectId && cv.CommitSha == commitSha)
                .Select(cv => cv.Id).ToArrayAsync(ct);

        var files = await (
            from s in db.CoverageSourceFiles.AsNoTracking()
            join r in db.CoverageReports.AsNoTracking() on s.CoverageReportId equals r.Id
            where cvIds.Contains(r.ComponentVersionId)
            select new { s.Id, s.RelativePath }).ToListAsync(ct);

        var best = RepoPath.BestMatch(filePath, files.Select(f => f.RelativePath));
        if (best is null) return null;
        return (files.First(f => f.RelativePath == best).Id, RepoPath.Normalize(best));
    }

    // The flagged lines: the finding's line through as many lines as its snippet spans.
    private static (int From, int To) FlaggedRange(int? line, string? snippet)
    {
        if (line is not { } from) return (0, -1);
        var span = string.IsNullOrEmpty(snippet) ? 1 : SourceExcerpt.SplitLines(snippet.TrimEnd('\n', '\r')).Length;
        return (from, from + Math.Clamp(span, 1, SourceExcerpt.MaxSnippetLines) - 1);
    }

    private static List<CodeLine> Number(string[] lines, int first, int flagFrom, int flagTo) =>
        lines.Select((text, i) => new CodeLine(first + i, text, first + i >= flagFrom && first + i <= flagTo)).ToList();

    /// <summary>
    /// A GitHub link to the flagged lines AT THE SCANNED COMMIT — evidence, not "the file as it is today".
    /// Null unless the project names its repository and the build has a commit and the path is known
    /// repo-relative; a link built from an absolute runner path would 404.
    /// </summary>
    public static string? Permalink(string? repository, string? commitSha, string? relativePath, int line, int endLine)
    {
        if (string.IsNullOrWhiteSpace(repository) || string.IsNullOrWhiteSpace(commitSha)
            || string.IsNullOrWhiteSpace(relativePath) || !RepoPath.IsRelative(relativePath))
            return null;
        var parts = repository.Split('/');
        if (parts.Length != 2 || parts.Any(string.IsNullOrWhiteSpace)) return null;

        var path = string.Join('/', RepoPath.Normalize(relativePath).Split('/').Select(Uri.EscapeDataString));
        var anchor = line < 1 ? "" : endLine > line ? $"#L{line}-L{endLine}" : $"#L{line}";
        return $"https://github.com/{Uri.EscapeDataString(parts[0])}/{Uri.EscapeDataString(parts[1])}/blob/{Uri.EscapeDataString(commitSha)}/{path}{anchor}";
    }
}

public enum CodeOrigin
{
    /// <summary>Nothing held for this finding.</summary>
    None,
    /// <summary>The context the producer sent with the finding.</summary>
    Ingested,
    /// <summary>Cut from the same commit's coverage report.</summary>
    CoverageSource,
    /// <summary>Only the flagged lines; no context was available.</summary>
    SnippetOnly,
    /// <summary>A secret finding: its lines are the secret, so none are shown.</summary>
    Withheld,
}

public sealed record CodeLine(int Number, string Text, bool Flagged);

public sealed record FindingCode(
    string? Path, int? Line, CodeOrigin Origin, IReadOnlyList<CodeLine> Lines, string? Permalink, string? CommitSha);
