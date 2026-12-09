using Tamp.Conformance.Quality;
using Tamp.Findings.Build.Ingest;

namespace Tamp.Findings.Build.Adapters;

// TFND-300: maps Tamp.Conformance.Quality's analysis-coverage report onto POST /ingest/analysis-coverage.
public static class AnalysisCoverageIngestMapper
{
    public static AnalysisCoverageIngestRequestDto Map(AnalysisCoverageReport report, IngestBuildContext ctx, DateTimeOffset observedAt) =>
        new(
            ctx.Client, ctx.Project, ctx.Flavor, ctx.Version, ctx.CommitSha, ctx.Branch, ctx.BuildId, ctx.PullRequestRef,
            report.Languages.Select(l => new AnalysisCoverageLanguageIngestDto(
                l.LanguageName, l.FilesTotal, l.FilesAnalyzed, l.Loc, l.PercentAnalyzed, l.AnalyzedByTools, l.UnanalyzedPaths)).ToList(),
            new AnalysisCoverageOverallIngestDto(report.Overall.LanguagesWithFootprintNoAnalyzer, report.Overall.Excludes),
            observedAt,
            ctx.Actor);
}

// Wire shape of POST /ingest/analysis-coverage (Api.Contracts.AnalysisCoverageIngestRequest), restated here
// because the build talks to the API only over HTTP.
// TODO(TAM-303): Tamp.Ingest.V1 has no PostAnalysisCoverageAsync, so this DTO and the post through the repo's own
// IngestClient stand in for it; switch to the typed client method once it ships.
public sealed record AnalysisCoverageIngestRequestDto(
    string Client,
    string Project,
    string? Flavor,
    string Version,
    string? CommitSha,
    string? Branch,
    string? BuildId,
    string? PullRequestRef,
    IReadOnlyList<AnalysisCoverageLanguageIngestDto> Languages,
    AnalysisCoverageOverallIngestDto? Overall = null,
    DateTimeOffset? ObservedAt = null,
    IngestActorDto? Actor = null);

public sealed record AnalysisCoverageLanguageIngestDto(
    string Language,
    int FilesTotal,
    int FilesAnalyzed,
    long Loc,
    double PercentAnalyzed,
    IReadOnlyList<string>? AnalyzedByTools = null,
    IReadOnlyList<string>? UnanalyzedPaths = null);

public sealed record AnalysisCoverageOverallIngestDto(
    IReadOnlyList<string>? LanguagesWithFootprintNoAnalyzer = null,
    IReadOnlyList<string>? Excludes = null);
