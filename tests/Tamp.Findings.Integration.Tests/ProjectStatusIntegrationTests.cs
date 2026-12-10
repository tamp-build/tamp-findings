using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Policy;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Suppressions;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;
using static Tamp.Findings.Integration.Tests.ApiAHarness;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-304: the portfolio reads a STORED per-project status instead of re-scoring every project
/// on every load. These pin the three things that make that safe:
///
/// <list type="bullet">
/// <item>Parity: the stored row is build-evaluation's answer, field for field, so the portfolio
/// and <c>/projects/{id}/build-evaluation</c> cannot disagree again.</item>
/// <item>Writers: each kind of write that moves a verdict input re-derives the row without anyone
/// reading the portfolio first.</item>
/// <item>Time: an input that moves with no write at all (SBOM age) is caught by the sweeper the
/// hourly worker runs.</item>
/// </list>
/// </summary>
[Collection(DatabaseCollection.Name)]
public class ProjectStatusIntegrationTests
{
    private readonly DatabaseFixture _fx;
    public ProjectStatusIntegrationTests(DatabaseFixture fx) => _fx = fx;

    // ---------------------------------------------------------------- seeding

    private async Task<Tree> ProjectAsync(ProjectArchetype? archetype, ProjectGatesConfig? gates = null)
    {
        var t = await ClientProjectAsync(_fx);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var p = await db.Projects.SingleAsync(x => x.Id == t.ProjectId);
        p.Archetype = archetype;
        p.GatesConfig = gates;
        await db.SaveChangesAsync();
        return t;
    }

    private static ProjectGatesConfig Gates(params (string Key, double? Threshold)[] on) => new()
    {
        Gates = on.ToDictionary(g => g.Key, g => new GateConfig { Enabled = true, Threshold = g.Threshold }),
    };

    private async Task<Guid> BuildAsync(Guid projectId, string? sha, DateTimeOffset? at = null, bool telemetryOnly = false)
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var cv = new ComponentVersion
        {
            ProjectId = projectId, VersionString = "1.0.0", BranchName = "main", CommitSha = sha,
            CreatedAt = at ?? DateTimeOffset.UtcNow, TelemetryOnly = telemetryOnly,
        };
        db.ComponentVersions.Add(cv);
        await db.SaveChangesAsync();
        return cv.Id;
    }

    private static string Sha() => Guid.NewGuid().ToString("N") + "abcdef01";

    private async Task<StoredProjectStatus?> StoredAsync(Guid projectId)
    {
        using var scope = _fx.Scope();
        return await _fx.Db(scope).ProjectStatuses.AsNoTracking().SingleOrDefaultAsync(s => s.ProjectId == projectId);
    }

    private async Task<string> CurrentFingerprintAsync(Guid projectId)
    {
        using var scope = _fx.Scope();
        return (await scope.ServiceProvider.GetRequiredService<ProjectStatusFingerprints>()
            .ForProjectsAsync([projectId])).GetValueOrDefault(projectId)!;
    }

    private async Task<StoredProjectStatus> RefreshAsync(Guid projectId)
    {
        using var scope = _fx.Scope();
        await scope.ServiceProvider.GetRequiredService<ProjectStatusService>().RefreshAsync(projectId);
        return (await StoredAsync(projectId))!;
    }

    private async Task<Principal> AdminAsync()
    {
        var id = await UserAsync(_fx, admin: true);
        return Principal.For(id, "admin", isAdmin: true, []);
    }

    // ---------------------------------------------------------------- parity

    /// <summary>The stored row against build-evaluation's own response, field for field.</summary>
    private async Task AssertParityAsync(Guid projectId)
    {
        var stored = await RefreshAsync(projectId);
        Assert.Equal(await CurrentFingerprintAsync(projectId), stored.InputsFingerprint);

        var admin = Http(_fx, await UserAsync(_fx, admin: true));
        var resp = await admin.GetAsync($"/projects/{projectId}/build-evaluation");
        if (resp.StatusCode == HttpStatusCode.NotFound)
        {
            Assert.Equal(ProjectStatusVerdict.NoBuilds, stored.Verdict);
            Assert.Null(stored.Score);
            Assert.Empty(stored.Gates);
            return;
        }
        Assert.True(resp.IsSuccessStatusCode, $"build-evaluation -> {(int)resp.StatusCode}");
        var eval = (await JsonAsync(resp)).RootElement;

        var blocking = eval.GetProperty("gatesBlocking").GetInt32();
        Assert.Equal(blocking > 0 ? ProjectStatusVerdict.Blocked : ProjectStatusVerdict.Clear, stored.Verdict);
        Assert.Equal(eval.GetProperty("currentScore").GetDouble(), stored.Score);
        Assert.Equal(eval.GetProperty("currentBand").GetString(), stored.Band);
        Assert.Equal(eval.GetProperty("current").GetProperty("commitSha").GetString(), stored.CommitSha);
        Assert.Equal(eval.GetProperty("current").GetProperty("versionString").GetString(), stored.VersionString);
        Assert.Equal(eval.GetProperty("policyName").GetString(), stored.PolicyName);
        Assert.Equal(eval.GetProperty("policyId").GetGuid(), stored.PolicyId ?? Guid.Empty);
        Assert.Equal(Nullable(eval, "priorScore"), stored.PriorScore);
        Assert.Equal(Nullable(eval, "deltaPoints"), stored.DeltaPoints is { } d ? Math.Round(d, 1) : null);

        var gates = eval.GetProperty("gates").EnumerateArray().Select(g => (
            Key: g.GetProperty("key").GetString(), Enabled: g.GetProperty("enabled").GetBoolean(),
            Verdict: g.GetProperty("verdict").GetString(), Blocks: g.GetProperty("blocks").GetBoolean(),
            Observed: g.GetProperty("observed").GetString(), Threshold: Nullable(g, "threshold"),
            Reason: g.GetProperty("reason").ValueKind == JsonValueKind.Null ? null : g.GetProperty("reason").GetString()))
            .ToList();
        Assert.Equal(gates, stored.Gates.Select(g => (
            Key: (string?)g.Key, g.Enabled, Verdict: (string?)g.Verdict, g.Blocks, Observed: (string?)g.Observed,
            g.Threshold, g.Reason)).ToList());
        Assert.Equal(gates.Where(g => g.Blocks).Select(g => g.Key), stored.BlockingGateKeys);
        Assert.Equal(blocking, stored.BlockingGateKeys.Count);

        // And the portfolio row is that row, not a second computation.
        using var scope = _fx.Scope();
        var rows = await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(Only(projectId));
        var row = rows.Single(r => r.ProjectId == projectId);
        Assert.Equal(stored.Score, row.Score);
        Assert.Equal(stored.Band, row.Band);
        Assert.Equal(blocking, row.Gates!.Blocking);
    }

    private static double? Nullable(JsonElement e, string name) =>
        e.GetProperty(name).ValueKind == JsonValueKind.Null ? null : e.GetProperty(name).GetDouble();

    [SkippableFact]
    public async Task Parity_a_project_with_no_builds()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        await AssertParityAsync(t.ProjectId);
        Assert.Equal(ProjectStatusVerdict.NoBuilds, (await StoredAsync(t.ProjectId))!.Verdict);
    }

    [SkippableFact]
    public async Task Parity_a_passing_project()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library, Gates((GateKeys.CriticalCves, 0)));
        var cv = await BuildAsync(t.ProjectId, Sha());
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Clean", "1.0.0", "MIT", null, null, []));
        await AddScanRunAsync(_fx, cv, ScannerKind.OsvScanner, ScanRunStatus.Succeeded, DateTimeOffset.UtcNow);

        await AssertParityAsync(t.ProjectId);
        Assert.Equal(ProjectStatusVerdict.Clear, (await StoredAsync(t.ProjectId))!.Verdict);
    }

    [SkippableFact]
    public async Task Parity_a_blocking_project()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library, Gates((GateKeys.CriticalCves, 0)));
        await BuildAsync(t.ProjectId, Sha(), DateTimeOffset.UtcNow.AddHours(-2)); // a prior, for the delta
        var cv = await BuildAsync(t.ProjectId, Sha());
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Bad", "1.0.0", "MIT", null, null, [(Cve(), Severity.Critical)]));
        await AddScanRunAsync(_fx, cv, ScannerKind.OsvScanner, ScanRunStatus.Succeeded, DateTimeOffset.UtcNow);

        await AssertParityAsync(t.ProjectId);
        var stored = (await StoredAsync(t.ProjectId))!;
        Assert.Equal(ProjectStatusVerdict.Blocked, stored.Verdict);
        Assert.Contains(GateKeys.CriticalCves, stored.BlockingGateKeys);
        Assert.NotNull(stored.PriorScore);
    }

    [SkippableFact]
    public async Task Parity_a_project_whose_latest_commit_is_telemetry_only()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        var evidenced = Sha();
        var cv = await BuildAsync(t.ProjectId, evidenced, DateTimeOffset.UtcNow.AddHours(-1));
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null, []));
        await BuildAsync(t.ProjectId, Sha(), telemetryOnly: true);

        await AssertParityAsync(t.ProjectId);
        var stored = (await StoredAsync(t.ProjectId))!;
        Assert.Equal(evidenced, stored.CommitSha);
        Assert.Equal(cv, stored.ComponentVersionId);
    }

    [SkippableFact]
    public async Task Parity_an_unclassified_project()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(archetype: null);
        var cv = await BuildAsync(t.ProjectId, Sha());
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null, []));

        await AssertParityAsync(t.ProjectId);
        // Unclassified fails UPWARD to Service: the stored gates are the service layer's, not none.
        Assert.Contains((await StoredAsync(t.ProjectId))!.Gates, g => g.Enabled);
    }

    // ---------------------------------------------------------------- writers

    [SkippableFact]
    public async Task Ingest_stores_the_status_without_anyone_reading_the_portfolio()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        var userId = await UserAsync(_fx, admin: true);
        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(t.ProjectId, "t304", userId, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var sha = Sha();
        var json = $$"""
            {"client":"{{t.ClientName}}","project":"{{t.ProjectName}}","version":"2.0.0",
             "commitSha":"{{sha}}","branch":"main",
             "components":[{"purl":"pkg:nuget/Foo@1.0.0","name":"Foo","version":"1.0.0"}],
             "dependencies":[]}
            """;
        Assert.Null(await StoredAsync(t.ProjectId));

        var resp = await http.PostAsync("/ingest/sbom", new StringContent(json, Encoding.UTF8, "application/json"));
        Assert.True(resp.IsSuccessStatusCode, $"sbom ingest -> {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync()}");

        var stored = await StoredAsync(t.ProjectId);
        Assert.NotNull(stored);
        Assert.Equal(sha, stored.CommitSha);
        Assert.Equal("2.0.0", stored.VersionString);
        Assert.Equal(await CurrentFingerprintAsync(t.ProjectId), stored.InputsFingerprint);
    }

    [SkippableFact]
    public async Task Setting_the_archetype_re_derives_the_status()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        var cv = await BuildAsync(t.ProjectId, Sha());
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null, []));
        var before = await RefreshAsync(t.ProjectId);

        using (var scope = _fx.Scope())
        {
            var r = await scope.ServiceProvider.GetRequiredService<ProjectSettingsService>().SaveArchetypeAsync(
                await AdminAsync(), ScopeTarget.Project(t.ClientId, t.ProjectId), t.ProjectId, ProjectArchetype.ServiceApp);
            Assert.True(r.Success, r.Error);
        }

        var after = (await StoredAsync(t.ProjectId))!;
        Assert.True(after.ComputedAt > before.ComputedAt, "the archetype save did not refresh the status");
        Assert.Equal(await CurrentFingerprintAsync(t.ProjectId), after.InputsFingerprint);
        // Service obliges more than Library does.
        Assert.True(after.Gates.Count(g => g.Enabled) > before.Gates.Count(g => g.Enabled));
    }

    [SkippableFact]
    public async Task Saving_gate_config_re_derives_the_status()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        var cv = await BuildAsync(t.ProjectId, Sha());
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Bad", "1.0.0", "MIT", null, null, [(Cve(), Severity.Critical)]));
        await AddScanRunAsync(_fx, cv, ScannerKind.OsvScanner, ScanRunStatus.Succeeded, DateTimeOffset.UtcNow);
        Assert.Equal(ProjectStatusVerdict.Clear, (await RefreshAsync(t.ProjectId)).Verdict);

        using (var scope = _fx.Scope())
        {
            var svc = scope.ServiceProvider.GetRequiredService<GateService>();
            var rows = (await svc.ListAsync(t.ProjectId))
                .Select(r => r.Key == GateKeys.CriticalCves ? r.With(true).With((double?)0) : r).ToList();
            var r = await svc.SaveAsync(await AdminAsync(), ScopeTarget.Project(t.ClientId, t.ProjectId), t.ProjectId, rows);
            Assert.True(r.Success, r.Error);
        }

        var after = (await StoredAsync(t.ProjectId))!;
        Assert.Equal(ProjectStatusVerdict.Blocked, after.Verdict);
        Assert.Contains(GateKeys.CriticalCves, after.BlockingGateKeys);
    }

    [SkippableFact]
    public async Task A_suppression_lapsing_re_derives_the_status()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library, Gates((GateKeys.CriticalSast, 0)));
        var cv = await BuildAsync(t.ProjectId, Sha());
        await AddScanRunAsync(_fx, cv, ScannerKind.OpenGrep, ScanRunStatus.Succeeded, DateTimeOffset.UtcNow);
        // Suppressed with nothing left covering it — exactly what an expired suppression leaves.
        await AddFindingsAsync(_fx, NewFinding(cv, ScannerKind.OpenGrep, Severity.Critical, $"t304.{Sfx()}",
            FindingStatus.Suppressed, path: "src/a.cs", line: 3));
        Assert.Equal(ProjectStatusVerdict.Clear, (await RefreshAsync(t.ProjectId)).Verdict);

        using (var scope = _fx.Scope())
            Assert.True(await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>()
                .SweepAsync(DateTimeOffset.UtcNow) >= 1);

        var after = (await StoredAsync(t.ProjectId))!;
        Assert.Equal(ProjectStatusVerdict.Blocked, after.Verdict);
        Assert.Contains(GateKeys.CriticalSast, after.BlockingGateKeys);
    }

    [SkippableFact]
    public async Task A_suppression_lapsing_on_a_build_with_no_commit_sha_re_derives_the_status()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        // No sha means no score snapshot to record — the path that refreshes the status directly.
        var t = await ProjectAsync(ProjectArchetype.Library, Gates((GateKeys.CriticalSast, 0)));
        var cv = await BuildAsync(t.ProjectId, sha: null);
        await AddScanRunAsync(_fx, cv, ScannerKind.OpenGrep, ScanRunStatus.Succeeded, DateTimeOffset.UtcNow);
        var rule = $"t304.{Sfx()}";
        await AddFindingsAsync(_fx, NewFinding(cv, ScannerKind.OpenGrep, Severity.Critical, rule,
            FindingStatus.Suppressed, path: "src/b.cs", line: 4));

        // A covering suppression that is still live NOW, so the SuppressionExpiryWorker running inside
        // the test host (it sweeps as of the real clock) leaves the finding alone. Without it the
        // finding is a bare Suppressed row, the worker may reopen it first, and this test's own sweep
        // then finds nothing to do — which is what failed CI on 2026-12-10 (TFND-312). The sweep
        // below runs as of a moment after the suppression lapses, so the reopen is this test's own.
        var now = DateTimeOffset.UtcNow;
        var admin = await AdminAsync();
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.Suppressions.Add(new Suppression
            {
                Scope = SuppressionScope.RuleEverywhere, RuleId = rule,
                ClientId = t.ClientId, ProjectId = t.ProjectId,
                CreatedByUserId = admin.UserId, CreatedByRole = ProjectRole.InfoSecOfficer,
                Reason = "seeded: lapses before the test's sweep, never before the background worker's",
                ExpiresAt = now.AddHours(1),
            });
            await db.SaveChangesAsync();
        }
        Assert.Equal(ProjectStatusVerdict.Clear, (await RefreshAsync(t.ProjectId)).Verdict);

        using (var scope = _fx.Scope())
            Assert.True(await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>()
                .SweepAsync(now.AddHours(2)) >= 1);

        Assert.Equal(ProjectStatusVerdict.Blocked, (await StoredAsync(t.ProjectId))!.Verdict);
    }

    [SkippableFact]
    public async Task Editing_the_scoring_policy_is_seen_at_read_time_and_settled_by_the_worker()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        var cv = await BuildAsync(t.ProjectId, Sha());
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null, []));

        Guid policyId;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var seed = await db.RiskPolicies.AsNoTracking().FirstAsync(p => p.IsDefault);
            var policy = new RiskPolicy { Name = $"t304-{Sfx()}", Config = seed.Config };
            db.RiskPolicies.Add(policy);
            (await db.Projects.SingleAsync(p => p.Id == t.ProjectId)).RiskPolicyId = policy.Id;
            await db.SaveChangesAsync();
            policyId = policy.Id;
        }
        var before = await RefreshAsync(t.ProjectId);
        Assert.Equal(policyId, before.PolicyId);

        var renamed = $"t304-renamed-{Sfx()}";
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var config = (await db.RiskPolicies.AsNoTracking().SingleAsync(p => p.Id == policyId)).Config;
            var r = await scope.ServiceProvider.GetRequiredService<PolicyService>()
                .SaveAsync(await AdminAsync(), policyId, config, renamed, null);
            Assert.True(r.Success, r.Error);
        }

        // An estate-wide edit is the worker's, not the request's: the row is untouched, but a reader
        // can see it predates the edit (and the portfolio re-derives it), and the edit is queued.
        var stale = (await StoredAsync(t.ProjectId))!;
        Assert.Equal(before.PolicyName, stale.PolicyName);
        Assert.NotEqual(await CurrentFingerprintAsync(t.ProjectId), stale.InputsFingerprint);

        using (var scope = _fx.Scope())
        {
            var queue = scope.ServiceProvider.GetRequiredService<ProjectStatusRefreshQueue>();
            Assert.True(queue.Drain().All, "a scoring policy edit should queue an estate-wide refresh");

            // What the worker does with it, narrowed to this project so the test does not sweep the
            // whole shared database.
            var result = await scope.ServiceProvider.GetRequiredService<ProjectStatusSweeper>()
                .RunAsync(new ProjectStatusRefreshRequest(false, [t.ProjectId], []));
            Assert.Equal(new ProjectStatusSweepResult(1, 0), result);
        }

        var settled = (await StoredAsync(t.ProjectId))!;
        Assert.Equal(renamed, settled.PolicyName);
        Assert.Equal(await CurrentFingerprintAsync(t.ProjectId), settled.InputsFingerprint);
    }

    // ---------------------------------------------------------------- time

    [SkippableFact]
    public async Task The_worker_sweep_catches_an_sbom_ageing_past_its_gate()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library, Gates((GateKeys.SbomAge, 30)));
        var cv = await BuildAsync(t.ProjectId, Sha());
        var sbom = await SbomAsync(_fx, cv, null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null, []));
        Assert.Equal(ProjectStatusVerdict.Clear, (await RefreshAsync(t.ProjectId)).Verdict);

        // Time passes. Nothing is written that any hook could see.
        using (var scope = _fx.Scope())
            await _fx.Db(scope).SbomSnapshots.Where(s => s.Id == sbom.SnapshotId)
                .ExecuteUpdateAsync(u => u.SetProperty(s => s.IngestedAt, DateTimeOffset.UtcNow.AddDays(-60)));
        Assert.Equal(ProjectStatusVerdict.Clear, (await StoredAsync(t.ProjectId))!.Verdict);

        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<ProjectStatusSweeper>()
                .RunAsync(new ProjectStatusRefreshRequest(false, [t.ProjectId], []));

        var after = (await StoredAsync(t.ProjectId))!;
        Assert.Equal(ProjectStatusVerdict.Blocked, after.Verdict);
        Assert.Contains(GateKeys.SbomAge, after.BlockingGateKeys);
    }

    // ---------------------------------------------------------------- reads

    [SkippableFact]
    public async Task The_portfolio_serves_a_current_row_and_re_derives_a_stale_one()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        var cv = await BuildAsync(t.ProjectId, Sha());
        await SbomAsync(_fx, cv, null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null, []));
        var real = (await RefreshAsync(t.ProjectId)).Score;

        // A sentinel score with a CURRENT fingerprint is served as-is: the portfolio does not re-score.
        using (var scope = _fx.Scope())
            await _fx.Db(scope).ProjectStatuses.Where(s => s.ProjectId == t.ProjectId)
                .ExecuteUpdateAsync(u => u.SetProperty(s => s.Score, 42.5));
        Assert.Equal(42.5, await PortfolioScoreAsync(t.ProjectId));

        // The same row with a stale fingerprint is re-derived on read, and stored again.
        using (var scope = _fx.Scope())
            await _fx.Db(scope).ProjectStatuses.Where(s => s.ProjectId == t.ProjectId)
                .ExecuteUpdateAsync(u => u.SetProperty(s => s.InputsFingerprint, "stale"));
        Assert.Equal(real, await PortfolioScoreAsync(t.ProjectId));
        Assert.Equal(await CurrentFingerprintAsync(t.ProjectId), (await StoredAsync(t.ProjectId))!.InputsFingerprint);
    }

    [SkippableFact]
    public async Task One_page_view_re_derives_a_bounded_few_and_queues_the_rest()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        // The API pod has one core: a page view must never recompute the estate (TFND-303's lesson).
        var first = await ClientProjectAsync(_fx);
        var ids = new List<Guid> { first.ProjectId };
        for (var i = 0; i < PortfolioQuery.LiveBudget + 2; i++)
            ids.Add((await ClientProjectAsync(_fx, first.ClientId, first.ClientName)).ProjectId);
        foreach (var id in ids)
            await SbomAsync(_fx, await BuildAsync(id, Sha()), null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null, []));
        var visible = new VisibleSet(false, new HashSet<Guid> { first.ClientId }, new HashSet<Guid>());

        using var scope = _fx.Scope();
        var queue = scope.ServiceProvider.GetRequiredService<ProjectStatusRefreshQueue>();
        queue.Drain();
        var rows = await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(visible);

        Assert.Equal(ids.Count, rows.Count);
        var pending = rows.Where(r => r.Blocking.Contains(PortfolioQuery.PendingReason)).ToList();
        Assert.Equal(ids.Count - PortfolioQuery.LiveBudget, pending.Count);
        Assert.All(pending, r => Assert.Equal(ShipState.NoScan, r.Ship));
        Assert.All(rows.Except(pending), r => Assert.NotNull(r.Score));
        using (var check = _fx.Scope())
            Assert.Equal(PortfolioQuery.LiveBudget,
                await _fx.Db(check).ProjectStatuses.CountAsync(s => ids.Contains(s.ProjectId)));
        Assert.Equal(pending.Select(r => r.ProjectId).Order(), queue.Drain().Projects.Order());

        // The worker fills them in, serially, the projects with no row first.
        await scope.ServiceProvider.GetRequiredService<ProjectStatusSweeper>()
            .RunAsync(new ProjectStatusRefreshRequest(false, pending.Select(r => r.ProjectId).ToList(), []));
        rows = await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(visible);
        Assert.DoesNotContain(rows, r => r.Blocking.Contains(PortfolioQuery.PendingReason));
        Assert.Empty(queue.Drain().Projects);
    }

    private async Task<double?> PortfolioScoreAsync(Guid projectId)
    {
        using var scope = _fx.Scope();
        var rows = await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(Only(projectId));
        return rows.Single(r => r.ProjectId == projectId).Score;
    }

    // One project's view: the shared database's other projects have no stored status yet, and
    // a page view only re-derives a few rows itself.
    private static VisibleSet Only(Guid projectId) => new(false, new HashSet<Guid>(), new HashSet<Guid> { projectId });

    // ---------------------------------------------------------------- estate

    /// <summary>
    /// Carried over from TFND-303's parallel-portfolio test, whose reference was the old
    /// score-on-read loop. The reference is now build-evaluation itself, per project: a varied
    /// estate (no builds, telemetry only, clean, differing scores, gated and failing, gated and
    /// unanswered, stale, a real trend, identical twins) read through the portfolio must say what
    /// GateDecisionService says about each project, in worst-first order.
    /// </summary>
    [SkippableFact]
    public async Task The_portfolio_over_a_varied_estate_is_build_evaluation_per_project()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var (visible, projectIds) = await SeedEstateAsync();

        // As the worker's startup sweep would leave it.
        using (var scope = _fx.Scope())
            Assert.Equal(new ProjectStatusSweepResult(projectIds.Count, 0),
                await scope.ServiceProvider.GetRequiredService<ProjectStatusSweeper>()
                    .RunAsync(new ProjectStatusRefreshRequest(false, projectIds, [])));

        IReadOnlyList<PortfolioRow> rows;
        using (var scope = _fx.Scope())
            rows = await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(visible);

        Assert.Equal(14, rows.Count);
        Assert.Equal(4, rows.Count(r => r.Ship == ShipState.NoScan));
        Assert.Contains(rows, r => r.Ship == ShipState.Blocked);
        Assert.Contains(rows, r => r.Ship == ShipState.Clear);
        Assert.Contains(rows, r => r.IsStale);
        Assert.Contains(rows, r => r.Scored.Count >= 2);
        Assert.DoesNotContain(rows, r => r.Blocking.Contains(PortfolioQuery.PendingReason));

        var now = DateTimeOffset.UtcNow;
        foreach (var row in rows)
        {
            using var scope = _fx.Scope();
            var (status, r) = await scope.ServiceProvider.GetRequiredService<Tamp.Findings.Application.Risk.GateDecisionService>()
                .ForLatestAsync(row.ProjectId);
            if (r is null)
            {
                Assert.Equal(Tamp.Findings.Application.Risk.GateDecisionStatus.NoBuilds, status);
                Assert.Equal(ShipState.NoScan, row.Ship);
                Assert.Null(row.Score);
                continue;
            }
            Assert.Equal(r.CurrentScore, row.Score);
            Assert.Equal(r.CurrentBand, row.Band);
            Assert.Equal(r.Current.LatestCreatedAt, row.LastBuild);
            Assert.Equal(r.Evaluation.Results.Select(g => (g.Key, g.Enabled, g.Verdict, g.Blocks, g.Observed)),
                row.Gates!.Results.Select(g => (g.Key, g.Enabled, g.Verdict, g.Blocks, g.Observed)));
            var blocking = r.Evaluation.Results.Where(g => g.Blocks).Count()
                + (now - r.Current.LatestCreatedAt > PortfolioQuery.StaleAfter ? 1 : 0);
            Assert.Equal(blocking, row.Blocking.Count);
        }

        // Worst first: unanswered, then blocked, then by score — stable over client/project order.
        var expected = rows
            .OrderBy(r => r.ClientName, StringComparer.Ordinal).ThenBy(r => r.ProjectName, StringComparer.Ordinal)
            .OrderByDescending(r => r.Ship == ShipState.NoScan)
            .ThenByDescending(r => r.Ship == ShipState.Blocked)
            .ThenByDescending(r => r.Score ?? 0)
            .Select(r => r.ProjectId);
        Assert.Equal(expected, rows.Select(r => r.ProjectId));
    }

    // Two clients, fourteen projects (TFND-303's seed). Library archetype throughout, so the
    // gates in play are the ones each project sets itself: unclassified would fail upward to the
    // Service layer and every project would block on unanswered web/image/IaC gates.
    private async Task<(VisibleSet Visible, List<Guid> ProjectIds)> SeedEstateAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var now = DateTimeOffset.UtcNow;

        var a = new Client { Name = $"ps-a-{s}" };
        var b = new Client { Name = $"ps-b-{s}" };
        db.Clients.AddRange(a, b);

        var blockOnCriticalSast = Gates((GateKeys.CriticalSast, null));
        // Enabled for a scanner that never ran: an unanswered gate blocks too.
        var blockOnCves = Gates((GateKeys.CriticalCves, null));

        var ids = new List<Guid>();
        var n = 0;
        Project P(Client c, string name, ProjectGatesConfig? gates = null)
        {
            var p = new Project { ClientId = c.Id, Name = $"{name}-{s}", GatesConfig = gates, Archetype = ProjectArchetype.Library };
            db.Projects.Add(p);
            ids.Add(p.Id);
            return p;
        }
        ComponentVersion Build(Project p, DateTimeOffset at, bool telemetryOnly = false)
        {
            var cv = new ComponentVersion
            {
                ProjectId = p.Id, VersionString = $"0.{++n}.0", CommitSha = $"{s}{n:D4}",
                BranchName = "main", CreatedAt = at, TelemetryOnly = telemetryOnly,
            };
            db.ComponentVersions.Add(cv);
            return cv;
        }
        void Findings(ComponentVersion cv, Severity severity, int count)
        {
            for (var i = 0; i < count; i++)
                db.Findings.Add(new Finding
                {
                    ComponentVersionId = cv.Id, Hash = $"h{s}-{cv.VersionString}-{severity}-{i}",
                    Scanner = ScannerKind.OpenGrep, RuleId = $"r{i}", Severity = severity, Title = "seeded",
                    FirstSeen = cv.CreatedAt, LastSeen = cv.CreatedAt, Status = FindingStatus.Open,
                });
        }

        P(a, "a01-empty");
        P(b, "b01-empty");
        P(b, "b02-empty-gated", blockOnCriticalSast);
        Build(P(a, "a02-telemetry"), now.AddHours(-3), telemetryOnly: true);
        Build(P(a, "a03-clean"), now.AddHours(-1));
        Findings(Build(P(a, "a04-few-high"), now.AddHours(-2)), Severity.High, 2);
        Findings(Build(P(b, "b03-many-medium"), now.AddHours(-2)), Severity.Medium, 7);
        Findings(Build(P(b, "b04-critical"), now.AddHours(-2)), Severity.Critical, 3);
        Findings(Build(P(a, "a05-gated-critical", blockOnCriticalSast), now.AddHours(-4)), Severity.Critical, 1);
        Build(P(b, "b05-gated-unanswered", blockOnCves), now.AddHours(-4));
        Findings(Build(P(a, "a06-stale"), now.AddDays(-45)), Severity.Low, 3);
        var trend = P(b, "b06-trend");
        Findings(Build(trend, now.AddDays(-10)), Severity.Low, 1);
        Findings(Build(trend, now.AddDays(-5)), Severity.Medium, 2);
        Findings(Build(trend, now.AddDays(-1)), Severity.High, 4);
        Findings(Build(P(b, "b07-twin"), now.AddHours(-6)), Severity.High, 1);
        Findings(Build(P(b, "b08-twin"), now.AddHours(-6)), Severity.High, 1);

        await db.SaveChangesAsync();
        return (new VisibleSet(false, new HashSet<Guid> { a.Id, b.Id }, new HashSet<Guid>()), ids);
    }

    [SkippableFact]
    public async Task The_batched_trend_is_the_per_project_trend()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var t = await ProjectAsync(ProjectArchetype.Library);
        var shas = new[] { Sha(), Sha(), Sha() };
        for (var i = 0; i < shas.Length; i++)
        {
            var cv = await BuildAsync(t.ProjectId, shas[i], DateTimeOffset.UtcNow.AddHours(i - 3));
            await SbomAsync(_fx, cv, null, ("pkg:nuget/Foo", "1.0.0", "MIT", null, null,
                i == 1 ? [(Cve(), Severity.High)] : []));
        }
        // A telemetry-only commit is not a point on either.
        await BuildAsync(t.ProjectId, Sha(), telemetryOnly: true);
        var policyName = (await RefreshAsync(t.ProjectId)).PolicyName;

        using var scope = _fx.Scope();
        var trends = scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>();
        var single = await trends.LoadAsync(t.ProjectId, coverage: false, policyName: policyName);
        var batched = (await trends.LoadManyAsync(new Dictionary<Guid, string> { [t.ProjectId] = policyName }))[t.ProjectId];

        Assert.Equal(3, single.Points.Count);
        Assert.Equal(single.Truncated, batched.Truncated);
        Assert.Equal(single.Unscored, batched.Unscored);
        Assert.Equal(
            single.Points.Select(p => (p.CommitSha, p.BuiltAt, p.Score)),
            batched.Points.Select(p => (p.CommitSha, p.BuiltAt, p.Score)));
    }
}
