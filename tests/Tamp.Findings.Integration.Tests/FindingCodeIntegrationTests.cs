using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Code;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Build.Adapters;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

// TFND-276: SAST findings carry their code, and their identity rests on it rather than on a line number.
//
// The identity tests drive the real path end to end: the build's SourceSnippetReader over a file on disk,
// then POST /ingest/findings, then the agent surface's age and attribution signals — the consumers that
// a line-number identity was lying to.
[Collection(DatabaseCollection.Name)]
public sealed class FindingCodeIntegrationTests : IDisposable
{
    private readonly DatabaseFixture _fx;
    private readonly string _repo = Path.Combine(Path.GetTempPath(), "tfnd276-it-" + Guid.NewGuid().ToString("N")[..8]);

    public FindingCodeIntegrationTests(DatabaseFixture fx)
    {
        _fx = fx;
        Directory.CreateDirectory(Path.Combine(_repo, "src"));
    }

    public void Dispose() => Directory.Delete(_repo, recursive: true);

    private const string Endpoint = """
        namespace Api;
        static class Tokens
        {
            static object? Mint(object? deny)
            {
                if (deny is not null) return deny;
                var token = Create();
                if (deny is not null) return deny;
                return token;
            }
        }
        """;

    private sealed record World(HttpClient Http, string Client, string Project, Guid ProjectId, Guid ClientId, Principal Admin);

    private async Task<World> SeedAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var (client, project) = await AppCovSeed.ClientProjectAsync(db, "code");
        var token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
            .MintProjectTokenAsync(project.Id, "code", actors.Admin.UserId, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new World(http, client.Name, project.Name, project.Id, client.Id, actors.Admin);
    }

    // What the build does: read each flagged line from the checkout, post the batch.
    private async Task PostBuildAsync(World w, string sha, params (string Rule, int Line)[] results)
    {
        var reader = new SourceSnippetReader(_repo);
        var findings = results.Select(r =>
        {
            var e = reader.Read(new Uri(Path.Combine(_repo, "src", "Tokens.cs")).AbsoluteUri, r.Line, r.Line)!;
            return new
            {
                ruleId = r.Rule, severity = "High", title = r.Rule, filePath = e.RelativePath, line = r.Line,
                snippet = e.Snippet, codeContext = e.Context.Text, codeContextFirstLine = e.Context.FirstLine,
            };
        }).ToArray();

        var resp = await w.Http.PostAsJsonAsync("/ingest/findings", new
        {
            client = w.Client, project = w.Project, version = sha[..7], commitSha = sha, branch = "main",
            scanner = "Roslyn", findings,
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
    }

    private static string Sha(char c) => new string(c, 40);

    [SkippableFact]
    public async Task A_blank_line_added_above_a_finding_keeps_its_identity_and_its_age()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        File.WriteAllText(Path.Combine(_repo, "src", "Tokens.cs"), Endpoint);
        await PostBuildAsync(w, Sha('a'), ("IDE0059", 7));

        File.WriteAllText(Path.Combine(_repo, "src", "Tokens.cs"), "\n" + Endpoint);   // the edit
        await PostBuildAsync(w, Sha('b'), ("IDE0059", 8));

        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var rows = await db.Findings.AsNoTracking()
            .Where(f => f.ComponentVersion!.ProjectId == w.ProjectId)
            .OrderBy(f => f.FirstSeen)
            .ToListAsync();
        Assert.Equal(2, rows.Count);
        Assert.Equal(rows[0].Hash, rows[1].Hash);
        Assert.Equal("src/Tokens.cs", rows[1].FilePath);
        Assert.Equal("        var token = Create();", rows[1].Snippet);
        Assert.Equal(5, rows[1].CodeContextFirstLine);

        // What the identity is FOR: the agent surface's age and attribution. With a line-number hash the
        // second build's finding was a year-old problem reported as born today, and "introduced" by an
        // edit that only added a blank line.
        var agent = new AgentIdentity(Guid.NewGuid(), "agent", w.Admin, ScopeTarget.Project(w.ClientId, w.ProjectId));
        var page = await scope.ServiceProvider.GetRequiredService<AgentReadService>()
            .FindingsAsync(agent, new AgentFindingsFilter(CommitSha: Sha('b')));
        var f = Assert.Single(page.Findings);
        Assert.Equal(rows[0].FirstSeen, f.FirstSeenInProject, TimeSpan.FromMilliseconds(1));
        Assert.False(f.IntroducedInThisBuild);
    }

    [SkippableFact]
    public async Task The_same_rule_on_two_identical_lines_stays_two_findings_and_both_survive_the_edit()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        // Lines 6 and 8 are both `if (deny is not null) return deny;`. Keyed on the snippet alone they
        // were one finding; that was 26 of 560 Roslyn findings on tamp-findings.
        File.WriteAllText(Path.Combine(_repo, "src", "Tokens.cs"), Endpoint);
        await PostBuildAsync(w, Sha('c'), ("RCS1173", 6), ("RCS1173", 8));
        File.WriteAllText(Path.Combine(_repo, "src", "Tokens.cs"), "\n\n" + Endpoint);
        await PostBuildAsync(w, Sha('d'), ("RCS1173", 8), ("RCS1173", 10));

        using var scope = _fx.Scope();
        var byBuild = (await _fx.Db(scope).Findings.AsNoTracking()
                .Where(f => f.ComponentVersion!.ProjectId == w.ProjectId)
                .Select(f => new { f.ComponentVersion!.CommitSha, f.Hash })
                .ToListAsync())
            .GroupBy(x => x.CommitSha)
            .ToDictionary(g => g.Key!, g => g.Select(x => x.Hash).OrderBy(h => h).ToArray());

        Assert.Equal(2, byBuild[Sha('c')].Distinct().Count());
        Assert.Equal(byBuild[Sha('c')], byBuild[Sha('d')]);
    }

    [SkippableFact]
    public async Task Code_comes_from_the_ingested_context_first()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        File.WriteAllText(Path.Combine(_repo, "src", "Tokens.cs"), Endpoint);
        await PostBuildAsync(w, Sha('e'), ("IDE0059", 7));

        using var scope = _fx.Scope();
        var id = await _fx.Db(scope).Findings.Where(f => f.ComponentVersion!.ProjectId == w.ProjectId).Select(f => f.Id).SingleAsync();
        var code = (await scope.ServiceProvider.GetRequiredService<FindingCodeQuery>().LoadAsync(w.ProjectId, id))!;

        Assert.Equal(CodeOrigin.Ingested, code.Origin);
        Assert.Equal("src/Tokens.cs", code.Path);
        Assert.Equal(Enumerable.Range(4, 7), code.Lines.Select(l => l.Number));
        var flagged = Assert.Single(code.Lines, l => l.Flagged);
        Assert.Equal(7, flagged.Number);
        Assert.Equal("        var token = Create();", flagged.Text);
        Assert.Null(code.Permalink);   // the project names no repository
    }

    // A finding ingested before the build sent code: absolute runner path, no snippet, no context. Its
    // commit's coverage report (on another flavor's build) holds the file.
    private static async Task<(Guid ProjectId, Finding Legacy, Finding Secret, Finding Elsewhere)> SeedLegacyAsync(
        Tamp.Findings.Data.FindingsDbContext db, string? repository)
    {
        var (_, project) = await AppCovSeed.ClientProjectAsync(db, "code-legacy");
        project.SourceHostId = repository is null ? null : SourceHost.GitHubComId;   // TFND-307
        project.RepoPath = repository;
        var sha = Guid.NewGuid().ToString("N") + "00000000";
        var sast = await AppCovSeed.BuildAsync(db, project.Id, sha);
        sast.Flavor = "net10";
        var tests = await AppCovSeed.BuildAsync(db, project.Id, sha);
        tests.Flavor = "tests";
        var newer = await AppCovSeed.BuildAsync(db, project.Id, "f".PadLeft(40, 'f'));

        Finding F(Guid cv, ScannerKind scanner, string? sub, string path, int line) => new()
        {
            ComponentVersionId = cv, Hash = Guid.NewGuid().ToString("N"), Scanner = scanner, RuleId = "S1",
            Severity = Severity.High, Title = "t", FilePath = path, Line = line, SubCategory = sub,
        };
        var legacy = F(sast.Id, ScannerKind.Roslyn, null, "file:///home/runner/work/app/app/src/Api/Program.cs", 10);
        var secret = F(sast.Id, ScannerKind.TruffleHog, null, "src/Api/Program.cs", 10);
        var elsewhere = F(newer.Id, ScannerKind.Roslyn, null, "file:///home/runner/work/app/app/src/Api/Program.cs", 10);
        db.Findings.AddRange(legacy, secret, elsewhere);

        var report = new CoverageReport { ComponentVersionId = tests.Id, ToolName = "Coverlet" };
        db.CoverageReports.Add(report);
        db.CoverageSourceFiles.AddRange(
            new CoverageSourceFile
            {
                CoverageReportId = report.Id, RelativePath = "src/Api/Program.cs",
                SourceText = string.Join("\r\n", Enumerable.Range(1, 30).Select(i => $"program line {i}")),
            },
            new CoverageSourceFile { CoverageReportId = report.Id, RelativePath = "Program.cs", SourceText = "decoy" });
        await db.SaveChangesAsync();
        return (project.Id, legacy, secret, elsewhere);
    }

    [SkippableFact]
    public async Task A_finding_with_no_code_is_shown_from_the_same_commits_coverage_source()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var (projectId, legacy, _, _) = await SeedLegacyAsync(_fx.Db(scope), "acme/app");
        var q = scope.ServiceProvider.GetRequiredService<FindingCodeQuery>();

        var code = (await q.LoadAsync(projectId, legacy.Id))!;

        Assert.Equal(CodeOrigin.CoverageSource, code.Origin);
        Assert.Equal("src/Api/Program.cs", code.Path);   // the longest match, not the "Program.cs" decoy
        Assert.Equal(Enumerable.Range(7, 7), code.Lines.Select(l => l.Number));
        Assert.Equal("program line 10", Assert.Single(code.Lines, l => l.Flagged).Text);
        Assert.Equal($"https://github.com/acme/app/blob/{code.CommitSha}/src/Api/Program.cs#L10", code.Permalink);
    }

    [SkippableFact]
    public async Task Another_commits_coverage_is_never_used_for_a_finding()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var (projectId, _, _, elsewhere) = await SeedLegacyAsync(_fx.Db(scope), "acme/app");

        // Line 10 of a different commit's copy of the file is not what the scanner flagged.
        var code = (await scope.ServiceProvider.GetRequiredService<FindingCodeQuery>().LoadAsync(projectId, elsewhere.Id))!;

        Assert.Equal(CodeOrigin.None, code.Origin);
        Assert.Empty(code.Lines);
        Assert.Null(code.Permalink);   // no repo-relative path is known for it
    }

    [SkippableFact]
    public async Task Secret_findings_never_show_code_even_when_the_file_is_covered()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var (projectId, _, secret, _) = await SeedLegacyAsync(_fx.Db(scope), null);

        var code = (await scope.ServiceProvider.GetRequiredService<FindingCodeQuery>().LoadAsync(projectId, secret.Id))!;

        Assert.Equal(CodeOrigin.Withheld, code.Origin);
        Assert.Empty(code.Lines);
    }

    [SkippableFact]
    public async Task A_finding_id_from_another_project_answers_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var (_, legacy, _, _) = await SeedLegacyAsync(db, null);
        var (_, other) = await AppCovSeed.ClientProjectAsync(db, "code-other");

        Assert.Null(await scope.ServiceProvider.GetRequiredService<FindingCodeQuery>().LoadAsync(other.Id, legacy.Id));
    }

    [Theory]
    [InlineData("acme/app", "abc123", "src/A b.cs", 5, 5, "https://github.com/acme/app/blob/abc123/src/A%20b.cs#L5")]
    [InlineData("acme/app", "abc123", "src/A.cs", 5, 7, "https://github.com/acme/app/blob/abc123/src/A.cs#L5-L7")]
    [InlineData(null, "abc123", "src/A.cs", 5, 5, null)]
    [InlineData("acme/app", null, "src/A.cs", 5, 5, null)]
    [InlineData("acme/app", "abc123", "/home/runner/src/A.cs", 5, 5, null)]
    [InlineData("https://github.com/acme/app", "abc123", "src/A.cs", 5, 5, null)]
    public void Permalinks_are_built_only_from_a_repository_a_commit_and_a_relative_path(
        string? repo, string? sha, string path, int line, int end, string? expected)
    {
        var source = repo is null ? null : new Tamp.Findings.Domain.SourceHosts.SourceRepository(
            Tamp.Findings.Domain.SourceHosts.SourceRepository.GitHubCom, repo);
        Assert.Equal(expected, FindingCodeQuery.Permalink(source, sha, path, line, end));
    }
}
