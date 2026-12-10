using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Suppressions;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using static Tamp.Findings.Integration.Tests.ApiAHarness;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// A plain suppression applies to the findings that ALREADY exist the moment it is authored, and
/// stops applying the moment it is withdrawn (TFND-315).
///
/// The lab defect: 18 RuleOnFile rows authored through POST /suppressions were stored and audited,
/// and all 581 findings they covered stayed Open with the score unmoved, because only ingest ever
/// applied a suppression. These drive the real endpoints and read the database afterwards.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class SuppressionRetroactiveIntegrationTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private const string File = "renderer/src/celebration.ts";

    private sealed record World(
        string Rule, Guid AdminId, HttpClient Admin,
        Guid ClientA, Guid A1, Guid A2, Guid ClientB, Guid B1,
        string LatestSha,
        Guid Covered, Guid Covered2, Guid OlderBuild, Guid OtherFile, Guid OtherRule, Guid Accepted,
        Guid A2Covered, Guid B1Covered);

    private async Task<World> SeedAsync()
    {
        var s = Sfx();
        var rule = $"typescript:S2245-{s}";
        var adminId = await UserAsync(_fx, admin: true);
        var clientA = new Client { Name = $"retro-a-{s}" };
        var clientB = new Client { Name = $"retro-b-{s}" };
        var a1 = new Project { ClientId = clientA.Id, Name = $"a1-{s}" };
        var a2 = new Project { ClientId = clientA.Id, Name = $"a2-{s}" };
        var b1 = new Project { ClientId = clientB.Id, Name = $"b1-{s}" };

        var now = DateTimeOffset.UtcNow;
        var latestSha = Sha();
        var older = new ComponentVersion { ProjectId = a1.Id, VersionString = "1.0", CommitSha = Sha(), BranchName = "main", CreatedAt = now.AddDays(-2) };
        var latest = new ComponentVersion { ProjectId = a1.Id, VersionString = "1.1", CommitSha = latestSha, BranchName = "main", CreatedAt = now.AddMinutes(-5) };
        var cvA2 = new ComponentVersion { ProjectId = a2.Id, VersionString = "1.0", CommitSha = Sha(), BranchName = "main", CreatedAt = now.AddMinutes(-5) };
        var cvB1 = new ComponentVersion { ProjectId = b1.Id, VersionString = "1.0", CommitSha = Sha(), BranchName = "main", CreatedAt = now.AddMinutes(-5) };

        Finding F(ComponentVersion cv, string r, string path, FindingStatus status = FindingStatus.Open) => new()
        {
            ComponentVersionId = cv.Id, Hash = Guid.NewGuid().ToString("N"), Scanner = ScannerKind.SonarQube,
            RuleId = r, Severity = Severity.Medium, Title = r, FilePath = path, Status = status,
        };
        var covered = F(latest, rule, File);
        var covered2 = F(latest, rule, File);
        var olderBuild = F(older, rule, File);
        var otherFile = F(latest, rule, "renderer/src/game.ts");
        var otherRule = F(latest, rule + "-other", File);
        var accepted = F(latest, rule, File, FindingStatus.Accepted);
        var a2Covered = F(cvA2, rule, File);
        var b1Covered = F(cvB1, rule, File);

        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.Clients.AddRange(clientA, clientB);
            db.Projects.AddRange(a1, a2, b1);
            db.ComponentVersions.AddRange(older, latest, cvA2, cvB1);
            db.Findings.AddRange(covered, covered2, olderBuild, otherFile, otherRule, accepted, a2Covered, b1Covered);
            await db.SaveChangesAsync();
        }

        return new World(rule, adminId, Http(_fx, adminId),
            clientA.Id, a1.Id, a2.Id, clientB.Id, b1.Id, latestSha,
            covered.Id, covered2.Id, olderBuild.Id, otherFile.Id, otherRule.Id, accepted.Id, a2Covered.Id, b1Covered.Id);
    }

    private static string Sha() => (Guid.NewGuid().ToString("N") + "00000000")[..40];

    private static object Req(SuppressionScope scope, Guid? projectId, string? ruleId = null, string? filePath = null, Guid? findingId = null) => new
    {
        scope = scope.ToString(), projectId, ruleId, filePath, findingId,
        reason = "cosmetic randomness: the deal is seeded server-side",
        expiresAt = DateTimeOffset.UtcNow.AddDays(30),
    };

    private static async Task<Guid> AuthorAsync(World w, object req)
    {
        var resp = await w.Admin.PostAsJsonAsync("/suppressions", req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await JsonAsync(resp)).RootElement.GetProperty("id").GetGuid();
    }

    private static async Task WithdrawAsync(World w, Guid id) =>
        Assert.Equal(HttpStatusCode.NoContent, (await w.Admin.DeleteAsync($"/suppressions/{id}")).StatusCode);

    private async Task<FindingStatus> StatusAsync(Guid findingId)
    {
        using var scope = _fx.Scope();
        return await _fx.Db(scope).Findings.AsNoTracking().Where(f => f.Id == findingId).Select(f => f.Status).SingleAsync();
    }

    private async Task<List<AuditEntry>> ReevaluationsAsync(Guid projectId)
    {
        using var scope = _fx.Scope();
        return await _fx.Db(scope).AuditEntries.AsNoTracking()
            .Where(a => a.Action == AuditActions.FindingsSuppressionReevaluated && a.ProjectId == projectId)
            .OrderBy(a => a.At)
            .ToListAsync();
    }

    // ---- authoring ------------------------------------------------------------------------------

    [SkippableFact]
    public async Task Authoring_a_RuleOnFile_suppression_dismisses_the_existing_matching_findings_and_refreshes_the_status()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var started = DateTimeOffset.UtcNow;

        await AuthorAsync(w, Req(SuppressionScope.RuleOnFile, w.A1, w.Rule, File));

        // The latest build's matching rows, at once — no ingest in between.
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered2));
        // Every build, the way the expiry sweep reopens across every build.
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.OlderBuild));
        // Nothing the row does not name, nothing a signed decision holds, nothing beyond its project.
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.OtherFile));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.OtherRule));
        Assert.Equal(FindingStatus.Accepted, await StatusAsync(w.Accepted));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.A2Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.B1Covered));

        var audit = Assert.Single(await ReevaluationsAsync(w.A1));
        Assert.Equal(AuditClass.Risk, audit.Class);
        Assert.Contains("RuleOnFile suppression authored", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains($"{w.Rule} on {File}", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains("3 finding row(s) suppressed, 0 reopened", audit.Detail!, StringComparison.Ordinal);

        // The score moved: the newest affected build is re-frozen and the stored status re-derived
        // (TFND-176 / TFND-304), so the portfolio shows it without waiting for a build.
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var status = await db.ProjectStatuses.AsNoTracking().SingleAsync(p => p.ProjectId == w.A1);
        Assert.True(status.ComputedAt >= started.AddSeconds(-1));
        Assert.True(await db.ScoreSnapshots.AsNoTracking().AnyAsync(x => x.ProjectId == w.A1 && x.CommitSha == w.LatestSha));
    }

    [SkippableFact]
    public async Task Withdrawing_it_reopens_what_it_alone_covered()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var id = await AuthorAsync(w, Req(SuppressionScope.RuleOnFile, w.A1, w.Rule, File));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));

        await WithdrawAsync(w, id);

        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered2));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.OlderBuild));
        Assert.Equal(FindingStatus.Accepted, await StatusAsync(w.Accepted));

        var withdrawn = (await ReevaluationsAsync(w.A1)).Last();
        Assert.Contains("RuleOnFile suppression withdrawn", withdrawn.Detail!, StringComparison.Ordinal);
        Assert.Contains("0 finding row(s) suppressed, 3 reopened", withdrawn.Detail!, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_RuleEverywhere_suppression_covers_every_file_of_its_project_and_no_other()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        var id = await AuthorAsync(w, Req(SuppressionScope.RuleEverywhere, w.A1, w.Rule));

        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.OtherFile));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.OtherRule));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.A2Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.B1Covered));

        await WithdrawAsync(w, id);
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.OtherFile));
    }

    // ---- tenancy --------------------------------------------------------------------------------

    [SkippableFact]
    public async Task A_suppression_in_one_client_never_touches_another()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        // Client B's project, the same rule and file as client A's findings.
        var inB = await AuthorAsync(w, Req(SuppressionScope.RuleOnFile, w.B1, w.Rule, File));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.B1Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.A2Covered));
        Assert.Empty(await ReevaluationsAsync(w.A1));

        // And the other way: A's row, and A's withdrawal, leave B's finding as B's row decided.
        var inA = await AuthorAsync(w, Req(SuppressionScope.RuleOnFile, w.A1, w.Rule, File));
        await WithdrawAsync(w, inA);
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.B1Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));

        await WithdrawAsync(w, inB);
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.B1Covered));
    }

    [SkippableFact]
    public async Task A_client_wide_row_reaches_every_project_of_its_client_and_a_legacy_instance_row_every_client()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        // Neither shape can be authored through the endpoint any more (TFND-132 requires a project),
        // but older rows exist, and the matcher honours them — so the re-evaluation must reach as far.
        Suppression Row(Guid? client) => new()
        {
            Scope = SuppressionScope.RuleOnFile, RuleId = w.Rule, FilePath = File, ClientId = client,
            CreatedByUserId = w.AdminId, CreatedByRole = ProjectRole.Architect, Reason = "legacy",
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(30),
        };

        var clientWide = Row(w.ClientA);
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.Suppressions.Add(clientWide);
            await db.SaveChangesAsync();
            var r = await scope.ServiceProvider.GetRequiredService<SuppressionReevaluationService>()
                .ReevaluateForAsync(clientWide, "authored");
            Assert.Equal(4, r.Suppressed);   // A1's three (both builds) and A2's one
            Assert.Equal(new[] { w.A1, w.A2 }.Order(), r.ProjectsChanged.Order());
        }
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.A2Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.B1Covered));

        var instanceWide = Row(null);
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.Suppressions.Add(instanceWide);
            await db.SaveChangesAsync();
            var r = await scope.ServiceProvider.GetRequiredService<SuppressionReevaluationService>()
                .ReevaluateForAsync(instanceWide, "authored");
            Assert.Equal([w.B1], r.ProjectsChanged);
        }
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.B1Covered));
    }

    // ---- overlapping coverage -------------------------------------------------------------------

    [SkippableFact]
    public async Task A_finding_another_suppression_still_covers_stays_suppressed_when_one_is_withdrawn()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var onFile = await AuthorAsync(w, Req(SuppressionScope.RuleOnFile, w.A1, w.Rule, File));
        var everywhere = await AuthorAsync(w, Req(SuppressionScope.RuleEverywhere, w.A1, w.Rule));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.OtherFile));

        await WithdrawAsync(w, onFile);
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));    // the RuleEverywhere row still stands
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.OtherFile));

        await WithdrawAsync(w, everywhere);
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.OtherFile));
    }

    [SkippableFact]
    public async Task A_finding_a_suppression_set_still_covers_stays_suppressed_when_the_plain_row_is_withdrawn()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        Guid set;
        using (var scope = _fx.Scope())
        {
            var sets = scope.ServiceProvider.GetRequiredService<SuppressionSetService>();
            var created = await sets.SaveAsync(w.AdminId, null, new SuppressionSetDraft(
                $"Cosmetic randomness {w.Rule}", "Outcomes are dealt server-side from a CSPRNG seed.", null, null,
                [new SuppressionSetEntryDraft([w.Rule], "**/celebration.ts")]));
            Assert.True(created.Success, created.Error);
            set = created.Value;
        }
        var plain = await AuthorAsync(w, Req(SuppressionScope.RuleOnFile, w.A1, w.Rule, File));
        using (var scope = _fx.Scope())
        {
            var attached = await scope.ServiceProvider.GetRequiredService<SuppressionSetService>()
                .AttachAsync(w.AdminId, set, null, w.A1, "cosmetic");
            Assert.True(attached.Success, attached.Error);
        }
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));

        await WithdrawAsync(w, plain);

        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered2));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.OlderBuild));
    }

    // ---- SingleFinding --------------------------------------------------------------------------

    [SkippableFact]
    public async Task A_SingleFinding_suppression_dismisses_its_finding_at_once_and_only_that_one()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        var id = await AuthorAsync(w, Req(SuppressionScope.SingleFinding, null, findingId: w.Covered));

        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered2));     // same rule and file, another row
        Assert.Contains("SingleFinding suppression authored", Assert.Single(await ReevaluationsAsync(w.A1)).Detail!,
            StringComparison.Ordinal);

        await WithdrawAsync(w, id);
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
    }

    [SkippableFact]
    public async Task A_row_that_reaches_nothing_changes_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        using var scope = _fx.Scope();
        var svc = scope.ServiceProvider.GetRequiredService<SuppressionReevaluationService>();
        Suppression Row(SuppressionScope s, Guid? finding = null, string? rule = null) => new()
        {
            Scope = s, FindingId = finding, RuleId = rule, ClientId = w.ClientA, ProjectId = w.A1,
            CreatedByUserId = w.AdminId, CreatedByRole = ProjectRole.Architect, Reason = "r",
        };

        Assert.Same(ReevaluationResult.None, await svc.ReevaluateForAsync(Row(SuppressionScope.SingleFinding), "authored"));
        Assert.Same(ReevaluationResult.None, await svc.ReevaluateForAsync(Row(SuppressionScope.SingleFinding, Guid.NewGuid()), "authored"));
        Assert.Same(ReevaluationResult.None, await svc.ReevaluateForAsync(Row(SuppressionScope.RuleEverywhere, rule: " "), "authored"));
        Assert.Same(ReevaluationResult.None, await svc.ReevaluateForAsync(Row((SuppressionScope)99, rule: w.Rule), "authored"));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
    }
}
