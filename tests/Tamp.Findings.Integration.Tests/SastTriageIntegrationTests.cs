using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Explorer;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.Suppressions;
using Tamp.Findings.Application.Triage;
using Tamp.Findings.Build.Adapters;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-277: SAST triage through the real path — the build's SourceSnippetReader over a file on disk,
/// POST /ingest/findings, then the triage service, the hourly sweep and the gates. Every verdict test
/// crosses a build boundary, because "a per-finding mark never reached the next build" is the defect.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class SastTriageIntegrationTests : IDisposable
{
    private readonly DatabaseFixture _fx;
    private readonly string _repo = Path.Combine(Path.GetTempPath(), "tfnd277-it-" + Guid.NewGuid().ToString("N")[..8]);

    public SastTriageIntegrationTests(DatabaseFixture fx)
    {
        _fx = fx;
        Directory.CreateDirectory(Path.Combine(_repo, "src"));
    }

    public void Dispose() => Directory.Delete(_repo, recursive: true);

    private const string Rule = "CA2100";
    private const string Code = """
        namespace Data;
        static class Query
        {
            static void Run(Cmd cmd, string id)
            {
                cmd.CommandText = "SELECT * FROM t WHERE id=" + id;
                cmd.Execute();
            }
        }
        """;
    private const int FlaggedLine = 6;

    private sealed record World(HttpClient Http, string Client, string Project, Guid ClientId, Guid ProjectId,
        Principal Admin, Principal Lead);

    private async Task<World> SeedAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var (client, project) = await AppCovSeed.ClientProjectAsync(db, "sast-tri");
        var gates = new ProjectGatesConfig();
        gates.Gates[GateKeys.CriticalSast] = new GateConfig { Enabled = true };
        project.GatesConfig = gates;
        db.Projects.Update(project);
        await db.SaveChangesAsync();

        var token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
            .MintProjectTokenAsync(project.Id, "sast-tri", actors.Admin.UserId, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new World(http, client.Name, project.Name, client.Id, project.Id, actors.Admin, actors.Lead);
    }

    /// <summary>One build: write the file, read the flagged line the way the build does, post receipt + finding.</summary>
    private async Task<string> BuildAsync(World w, string source, int line)
    {
        File.WriteAllText(Path.Combine(_repo, "src", "Query.cs"), source);
        var sha = Guid.NewGuid().ToString("N") + "00000000";
        var ctx = new { client = w.Client, project = w.Project, version = "1.0." + sha[..6], commitSha = sha, branch = "main" };

        var r = await w.Http.PostAsJsonAsync("/ingest/scan-runs", new
        {
            ctx.client, ctx.project, ctx.version, ctx.commitSha, ctx.branch,
            receipts = new[] { new { scanner = "Roslyn", status = "Succeeded", startedAt = DateTimeOffset.UtcNow, completedAt = DateTimeOffset.UtcNow, findingsCount = 1 } },
        });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);

        var e = new SourceSnippetReader(_repo).Read(new Uri(Path.Combine(_repo, "src", "Query.cs")).AbsoluteUri, line, line)!;
        var f = await w.Http.PostAsJsonAsync("/ingest/findings", new
        {
            ctx.client, ctx.project, ctx.version, ctx.commitSha, ctx.branch, scanner = "Roslyn",
            findings = new[]
            {
                new
                {
                    ruleId = Rule, severity = "Critical", title = "Review SQL queries for security vulnerabilities",
                    filePath = e.RelativePath, line, snippet = e.Snippet,
                    codeContext = e.Context.Text, codeContextFirstLine = e.Context.FirstLine,
                },
            },
        });
        Assert.Equal(HttpStatusCode.OK, f.StatusCode);
        return sha;
    }

    private async Task<Finding> RowOnAsync(World w, string sha)
    {
        using var scope = _fx.Scope();
        return await _fx.Db(scope).Findings.AsNoTracking()
            .SingleAsync(f => f.ComponentVersion!.ProjectId == w.ProjectId && f.ComponentVersion.CommitSha == sha);
    }

    private async Task<Result<TriageState>> ApplyAsync(
        World w, Principal actor, Finding f, TriageAction action, string reason = "read the code", DateTimeOffset? due = null)
    {
        using var scope = _fx.Scope();
        return await scope.ServiceProvider.GetRequiredService<FindingTriageService>()
            .ApplyAsync(actor, w.ProjectId, "sastSevere", new TriageKey(f.Scanner, f.RuleId, f.Hash), action, reason, due);
    }

    private async Task<TriageView> ViewAsync(World w, string sha)
    {
        using var scope = _fx.Scope();
        return await scope.ServiceProvider.GetRequiredService<FindingTriageService>().LoadAsync(w.ProjectId, sha, "sastSevere");
    }

    private async Task<GateResult> CriticalSastGateAsync(World w)
    {
        using var scope = _fx.Scope();
        var (status, result) = await scope.ServiceProvider.GetRequiredService<GateDecisionService>().ForLatestAsync(w.ProjectId);
        Assert.Equal(GateDecisionStatus.Ok, status);
        return result!.Evaluation.Results.Single(r => r.Key == GateKeys.CriticalSast);
    }

    [SkippableFact]
    public async Task A_false_positive_survives_the_next_build_and_an_unrelated_edit_above_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var n = await BuildAsync(w, Code, FlaggedLine);
        var first = await RowOnAsync(w, n);

        var res = await ApplyAsync(w, w.Lead, first, TriageAction.FalsePositive, "id is a validated int upstream");
        Assert.True(res.Success, res.Error);

        // Two lines added above the method: the flagged line moves, the code it flags does not.
        var n1 = await BuildAsync(w, "// header\n// licence\n" + Code, FlaggedLine + 2);
        var next = await RowOnAsync(w, n1);
        Assert.Equal(first.Hash, next.Hash);
        Assert.Equal(FlaggedLine + 2, next.Line);
        Assert.Equal(FindingStatus.Suppressed, next.Status);

        var view = await ViewAsync(w, n1);
        Assert.Empty(view.Active);
        var row = Assert.Single(view.Dismissed);
        Assert.Equal(TriageState.FalsePositive, row.State);
        Assert.Equal(w.Lead.Login, row.SetBy);
        Assert.Equal(2, row.SeenInCommits);
        Assert.Equal(n, row.FirstSeenCommit);
        Assert.Empty(view.NotInBuild);
    }

    [SkippableFact]
    public async Task Editing_the_flagged_line_opens_a_new_finding_and_the_old_mark_is_shown_as_not_carried()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var n = await BuildAsync(w, Code, FlaggedLine);
        var first = await RowOnAsync(w, n);
        Assert.True((await ApplyAsync(w, w.Lead, first, TriageAction.FalsePositive, "id is a validated int")).Success);

        // The flagged statement itself changes: a different string concatenation is a different judgement.
        var edited = Code.Replace("\"SELECT * FROM t WHERE id=\" + id", "\"DELETE FROM t WHERE id=\" + id", StringComparison.Ordinal);
        var n1 = await BuildAsync(w, edited, FlaggedLine);
        var next = await RowOnAsync(w, n1);
        Assert.NotEqual(first.Hash, next.Hash);
        Assert.Equal(FindingStatus.Open, next.Status);

        var view = await ViewAsync(w, n1);
        var row = Assert.Single(view.Active);
        Assert.Equal(TriageState.Open, row.State);
        Assert.Null(row.SetBy);
        // Not silently lingering: the earlier verdict is named on the new row and listed as matching nothing here.
        Assert.NotNull(row.Previously);
        Assert.Equal(TriageState.FalsePositive, row.Previously!.State);
        Assert.Equal("id is a validated int", row.Previously.Reason);
        Assert.Equal(first.Hash, Assert.Single(view.NotInBuild).Hash);

        // And it counts: the gate fails on the edited code.
        Assert.Equal(GateVerdict.Fail, (await CriticalSastGateAsync(w)).Verdict);
    }

    [SkippableFact]
    public async Task Dismissing_takes_it_out_of_the_score_and_the_gate_and_the_gate_says_how_many_were_dismissed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var sha = await BuildAsync(w, Code, FlaggedLine);
        var f = await RowOnAsync(w, sha);

        var before = await CriticalSastGateAsync(w);
        Assert.Equal(GateVerdict.Fail, before.Verdict);
        Assert.Equal("1 critical SAST", before.Observed);
        double SastPoints(ScoreSnapshot s) => s.Breakdown.GetValueOrDefault("sastSevere");
        using (var scope = _fx.Scope())
            Assert.True(SastPoints(await _fx.Db(scope).ScoreSnapshots.AsNoTracking().SingleAsync(s => s.ProjectId == w.ProjectId && s.CommitSha == sha)) > 0);

        Assert.True((await ApplyAsync(w, w.Lead, f, TriageAction.WontFix, "internal admin tool, accepted")).Success);

        var after = await CriticalSastGateAsync(w);
        Assert.Equal(GateVerdict.Pass, after.Verdict);
        Assert.Equal("0 critical SAST · 1 dismissed", after.Observed);
        using (var scope = _fx.Scope())
        {
            Assert.Equal(0, SastPoints(await _fx.Db(scope).ScoreSnapshots.AsNoTracking().SingleAsync(s => s.ProjectId == w.ProjectId && s.CommitSha == sha)));
            var entry = await _fx.Db(scope).AuditEntries.AsNoTracking()
                .SingleAsync(e => e.ProjectId == w.ProjectId && e.SubjectKind == nameof(FindingTriage));
            Assert.Equal(AuditActions.FindingWontFix, entry.Action);
            Assert.Equal(AuditClass.Risk, entry.Class);
            Assert.Contains("internal admin tool, accepted", entry.Detail);
        }

        // Confirm (Acknowledge) puts it back in the count, as reviewed.
        Assert.True((await ApplyAsync(w, w.Lead, f, TriageAction.Acknowledge, "real; fix scheduled")).Success);
        Assert.Equal(GateVerdict.Fail, (await CriticalSastGateAsync(w)).Verdict);
        Assert.Equal(FindingStatus.Open, (await RowOnAsync(w, sha)).Status);
    }

    [SkippableFact]
    public async Task A_wont_fix_reopens_when_its_expiry_passes()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var n = await BuildAsync(w, Code, FlaggedLine);
        var f = await RowOnAsync(w, n);
        // Minutes, not days: the sweep is global, and a far-future asOf would expire other tests' data.
        var expiry = DateTimeOffset.UtcNow.AddMinutes(2);
        Assert.True((await ApplyAsync(w, w.Lead, f, TriageAction.WontFix, "until the rewrite", expiry)).Success);

        var n1 = await BuildAsync(w, Code, FlaggedLine);
        Assert.Equal(FindingStatus.Suppressed, (await RowOnAsync(w, n1)).Status);

        // An hourly sweep before the date changes nothing.
        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>().SweepAsync(DateTimeOffset.UtcNow);
        Assert.Equal(FindingStatus.Suppressed, (await RowOnAsync(w, n1)).Status);

        // The first sweep after it reopens every build's row and withdraws the verdict.
        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>().SweepAsync(expiry.AddMinutes(1));
        Assert.Equal(FindingStatus.Open, (await RowOnAsync(w, n)).Status);
        Assert.Equal(FindingStatus.Open, (await RowOnAsync(w, n1)).Status);

        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var verdict = await db.FindingTriages.AsNoTracking().SingleAsync(t => t.ProjectId == w.ProjectId);
            Assert.Equal(TriageState.Open, verdict.State);
            Assert.Null(verdict.DueAt);
            Assert.Contains($"won't fix by {w.Lead.Login}", verdict.Reason);
            Assert.Contains("until the rewrite", verdict.Reason);

            var expired = await db.AuditEntries.AsNoTracking()
                .SingleAsync(e => e.ProjectId == w.ProjectId && e.Action == AuditActions.FindingWontFixExpired);
            Assert.Equal(AuditClass.Risk, expired.Class);
            Assert.Equal(verdict.Id, expired.SubjectId);
        }

        // And the next build does not bring the dismissal back.
        var n2 = await BuildAsync(w, Code, FlaggedLine);
        Assert.Equal(FindingStatus.Open, (await RowOnAsync(w, n2)).Status);
        var view = await ViewAsync(w, n2);
        Assert.Equal(TriageState.Open, Assert.Single(view.Active).State);
    }

    [SkippableFact]
    public async Task An_agent_cannot_dismiss_a_sast_finding_and_block_is_not_offered()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var sha = await BuildAsync(w, Code, FlaggedLine);
        var f = await RowOnAsync(w, sha);

        var agent = Principal.For(Guid.Empty, "agent:test", isAdmin: true, [ProjectRole.InfoSecOfficer]);
        var fp = await ApplyAsync(w, agent, f, TriageAction.FalsePositive);
        Assert.True(fp.WasDenied);
        Assert.Contains("ADR 0019", fp.Error);

        Assert.False((await ApplyAsync(w, w.Admin, f, TriageAction.Block)).Success);
        Assert.False((await ApplyAsync(w, w.Admin, f, TriageAction.Resolve)).Success);
        Assert.False((await ApplyAsync(w, w.Admin, f, TriageAction.FalsePositive, " ")).Success);

        using var scope = _fx.Scope();
        Assert.False(await _fx.Db(scope).FindingTriages.AnyAsync(t => t.ProjectId == w.ProjectId));
        Assert.Equal(FindingStatus.Open, (await RowOnAsync(w, sha)).Status);
    }

    [SkippableFact]
    public async Task A_finding_id_from_an_earlier_build_resolves_to_the_same_code_on_a_later_one()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var n = await BuildAsync(w, Code, FlaggedLine);
        var old = await RowOnAsync(w, n);
        var n1 = await BuildAsync(w, "\n" + Code, FlaggedLine + 1);

        using var scope = _fx.Scope();
        var svc = scope.ServiceProvider.GetRequiredService<FindingTriageService>();
        var key = await svc.KeyOfAsync(w.ProjectId, old.Id);
        var view = await svc.LoadAsync(w.ProjectId, n1, "sastSevere");
        Assert.Equal(key, Assert.Single(view.Active).Key);
        Assert.NotEqual(old.Id, view.Active[0].FindingId);
        // Another project's id answers nothing.
        Assert.Null(await svc.KeyOfAsync(Guid.NewGuid(), old.Id));
    }

    // ---------------------------------------------- the code lookups moved onto FindingCodeQuery

    private async Task<(Guid ClientId, Guid ProjectId, ComponentVersion Old, ComponentVersion Newer)> TwoBuildsAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var (client, project) = await AppCovSeed.ClientProjectAsync(db, "code-same");
        var old = await AppCovSeed.BuildAsync(db, project.Id, at: DateTimeOffset.UtcNow.AddHours(-2));
        var newer = await AppCovSeed.BuildAsync(db, project.Id);

        // Only the NEWER build covered the file, and its copy differs from the tree the old build scanned.
        var rep = new CoverageReport { ComponentVersionId = newer.Id };
        db.CoverageReports.Add(rep);
        db.CoverageSourceFiles.Add(new CoverageSourceFile
        {
            CoverageReportId = rep.Id, RelativePath = "src/Data/Query.cs",
            SourceText = string.Join('\n', Enumerable.Range(1, 30).Select(i => $"newer line {i}")),
        });
        await db.SaveChangesAsync();
        return (client.Id, project.Id, old, newer);
    }

    [SkippableFact]
    public async Task Mcp_get_finding_context_comes_from_the_findings_own_commit_never_a_newer_builds_copy()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (clientId, projectId, old, newer) = await TwoBuildsAsync();
        Guid onOld, onNewer, captured, secret;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            Finding F(ComponentVersion cv, ScannerKind s, string path) => new()
            {
                ComponentVersionId = cv.Id, Hash = Guid.NewGuid().ToString("N"), Scanner = s, RuleId = "R1",
                Severity = Severity.High, Title = "t", FilePath = path, Line = 10,
            };
            // The runner-absolute path SARIF emits: an exact-match lookup never found it.
            var a = F(newer, ScannerKind.Roslyn, "file:///home/runner/work/x/x/src/Data/Query.cs");
            var b = F(old, ScannerKind.Roslyn, "src/Data/Query.cs");
            var c = F(old, ScannerKind.Roslyn, "src/Data/Query.cs");
            c.CodeContext = "scanned 9\nscanned 10\nscanned 11";
            c.CodeContextFirstLine = 9;
            var d = F(newer, ScannerKind.TruffleHog, "src/Data/Query.cs");
            db.Findings.AddRange(a, b, c, d);
            await db.SaveChangesAsync();
            (onNewer, onOld, captured, secret) = (a.Id, b.Id, c.Id, d.Id);
        }

        using var s2 = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(s2));
        var agent = new AgentIdentity(Guid.NewGuid(), "agent", actors.Admin, ScopeTarget.Project(clientId, projectId));
        var reads = s2.ServiceProvider.GetRequiredService<AgentReadService>();

        var same = (await reads.FindingAsync(agent, onNewer, contextLines: 2))!;
        Assert.Equal(8, same.Context!.FirstLine);
        Assert.Contains("newer line 10", same.Context.Text);

        // The old build's finding: the newer build's copy is a different tree, so no context.
        Assert.Null((await reads.FindingAsync(agent, onOld))!.Context);
        // What the build captured is the context, whatever coverage exists elsewhere.
        var cap = (await reads.FindingAsync(agent, captured))!;
        Assert.Equal(9, cap.Context!.FirstLine);
        Assert.Contains("scanned 10", cap.Context.Text);
        // A secret's lines are the secret.
        Assert.Null((await reads.FindingAsync(agent, secret))!.Context);
    }

    [SkippableFact]
    public async Task The_explorer_source_viewer_reads_the_viewed_commits_coverage_and_matches_absolute_paths()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (_, projectId, old, newer) = await TwoBuildsAsync();
        using var scope = _fx.Scope();
        var q = scope.ServiceProvider.GetRequiredService<FindingsExplorerQuery>();
        const string absolute = "file:///home/runner/work/x/x/src/Data/Query.cs";

        Assert.StartsWith("newer line 1", await q.SourceAsync(projectId, newer.CommitSha, absolute));
        Assert.StartsWith("newer line 1", await q.SourceAsync(projectId, null, "src/Data/Query.cs"));   // newest build
        Assert.Null(await q.SourceAsync(projectId, old.CommitSha, absolute));
        Assert.Null(await q.SourceAsync(projectId, newer.CommitSha, "src/Data/QueryHelpers.cs"));
    }
}
