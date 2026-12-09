using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.Suppressions;
using Tamp.Findings.Application.Triage;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Hashing;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-278: triage verdicts keyed on a finding's stable identity, through the real
/// ingest endpoint — the defect being fixed is that a per-finding mark never reached the
/// next build, so every test here crosses at least one build boundary.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class FindingTriageIntegrationTests
{
    private readonly DatabaseFixture _fx;
    public FindingTriageIntegrationTests(DatabaseFixture fx) => _fx = fx;

    private const string Rule = "SQLServer";
    private const string Path = ".github/workflows/ci.yml";
    private const string Preview = "sqlserver://:********@localhost:5432?database=tamp_findings_test";

    private sealed record World(
        HttpClient Http, string Client, string Project, Guid ClientId, Guid ProjectId,
        Principal Admin, Principal Lead, Principal Architect, TriageKey Key);

    private async Task<World> SeedAsync(bool gateOn = true)
    {
        var s = Guid.NewGuid().ToString("N")[..8];
        User U(string tag, bool admin = false) => new()
        {
            Login = $"tri-{tag}-{s}", DisplayName = tag, Email = $"tri-{tag}-{s}@e.test", IsApproved = true, IsAdmin = admin,
        };
        var admin = U("admin", true); var lead = U("lead"); var arch = U("arch");
        var client = new Client { Name = $"tri-c-{s}" };
        var project = new Project { ClientId = client.Id, Name = $"tri-p-{s}" };
        if (gateOn)
        {
            var gates = new ProjectGatesConfig();
            gates.Gates[GateKeys.VerifiedSecrets] = new GateConfig { Enabled = true };
            project.GatesConfig = gates;
        }
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.Users.AddRange(admin, lead, arch);
            db.Clients.Add(client);
            db.Projects.Add(project);
            await db.SaveChangesAsync();
        }

        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(project.Id, "tri", admin.Id, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var key = new TriageKey(ScannerKind.TruffleHog, Rule,
            FindingHasher.Compute(ScannerKind.TruffleHog, Rule, Path, Preview, 33));
        return new World(http, client.Name, project.Name, client.Id, project.Id,
            Principal.For(admin.Id, admin.Login, true, []),
            Principal.For(lead.Id, lead.Login, false, [ProjectRole.LeadDev]),
            Principal.For(arch.Id, arch.Login, false, [ProjectRole.Architect]),
            key);
    }

    /// <summary>One build: a secret-scan receipt plus the findings (the secret, unless omitted).</summary>
    private static async Task<string> BuildAsync(World w, bool withSecret = true, int line = 33)
    {
        var sha = Guid.NewGuid().ToString("N") + "00000000";
        var ctx = new { client = w.Client, project = w.Project, version = "1.0." + sha[..6], commitSha = sha, branch = "main" };
        var r = await w.Http.PostAsJsonAsync("/ingest/scan-runs", new
        {
            ctx.client, ctx.project, ctx.version, ctx.commitSha, ctx.branch,
            receipts = new[] { new { scanner = "TruffleHog", status = "Succeeded", startedAt = DateTimeOffset.UtcNow, completedAt = DateTimeOffset.UtcNow, findingsCount = withSecret ? 1 : 0 } },
        });
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);

        var findings = withSecret
            ? new object[] { new { ruleId = Rule, severity = "High", title = "Potential SQLServer secret", filePath = Path, line, snippet = Preview } }
            : [];
        var f = await w.Http.PostAsJsonAsync("/ingest/findings", new
        {
            ctx.client, ctx.project, ctx.version, ctx.commitSha, ctx.branch, scanner = "TruffleHog", findings,
        });
        Assert.Equal(HttpStatusCode.OK, f.StatusCode);
        return sha;
    }

    private async Task<FindingStatus> StatusOnAsync(World w, string sha)
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        return await db.Findings.AsNoTracking()
            .Where(f => f.ComponentVersion!.ProjectId == w.ProjectId && f.ComponentVersion.CommitSha == sha && f.Hash == w.Key.Hash)
            .Select(f => f.Status).SingleAsync();
    }

    private async Task<Tamp.Findings.Application.Projects.Result<TriageState>> ApplyAsync(
        World w, Principal actor, TriageAction action, string reason = "checked by hand", DateTimeOffset? due = null)
    {
        using var scope = _fx.Scope();
        return await scope.ServiceProvider.GetRequiredService<FindingTriageService>()
            .ApplyAsync(actor, w.ProjectId, "secrets", w.Key, action, reason, due);
    }

    private async Task<GateResult> SecretsGateAsync(World w)
    {
        using var scope = _fx.Scope();
        var (status, result) = await scope.ServiceProvider.GetRequiredService<GateDecisionService>().ForLatestAsync(w.ProjectId);
        Assert.Equal(GateDecisionStatus.Ok, status);
        return result!.Evaluation.Results.Single(r => r.Key == GateKeys.VerifiedSecrets);
    }

    private async Task<int> UnverifiedSecretsAsync(World w, string sha)
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var ids = await db.ComponentVersions.Where(v => v.ProjectId == w.ProjectId && v.CommitSha == sha).Select(v => v.Id).ToListAsync();
        var inputs = await scope.ServiceProvider.GetRequiredService<RiskInputsBuilder>()
            .BuildAsync(ids, RiskPolicyDefaults.BuildTampStandardV1(), w.ProjectId, default);
        return inputs.SecretsUnverified;
    }

    [SkippableFact]
    public async Task A_false_positive_marked_on_build_N_stays_dismissed_on_build_N_plus_1()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var n = await BuildAsync(w);
        Assert.Equal(1, await UnverifiedSecretsAsync(w, n));

        var res = await ApplyAsync(w, w.Lead, TriageAction.FalsePositive, "CI test-DB connection string");
        Assert.True(res.Success, res.Error);
        Assert.Equal(FindingStatus.Suppressed, await StatusOnAsync(w, n));
        Assert.Equal(0, await UnverifiedSecretsAsync(w, n));

        // The next commit carries it forward — with the line moved, which must not matter
        // (the hash is over the redacted value, not the line).
        var n1 = await BuildAsync(w, line: 90);
        Assert.Equal(FindingStatus.Suppressed, await StatusOnAsync(w, n1));
        Assert.Equal(0, await UnverifiedSecretsAsync(w, n1));

        // Still visible, under Dismissed, with who and why.
        using var scope = _fx.Scope();
        var view = await scope.ServiceProvider.GetRequiredService<FindingTriageService>().LoadAsync(w.ProjectId, n1, "secrets");
        Assert.Empty(view.Active);
        var row = Assert.Single(view.Dismissed);
        Assert.Equal(TriageState.FalsePositive, row.State);
        Assert.Equal(w.Lead.Login, row.SetBy);
        Assert.Equal("CI test-DB connection string", row.Reason);
        Assert.Equal(2, row.SeenInCommits);
        Assert.Equal(n, row.FirstSeenCommit);
    }

    [SkippableFact]
    public async Task Dismissing_drops_the_secrets_contribution_and_refreezes_the_newest_snapshot()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var sha = await BuildAsync(w);

        double SecretsPoints(ScoreSnapshot s) => s.Breakdown.GetValueOrDefault("secrets");
        ScoreSnapshot before;
        using (var scope = _fx.Scope())
            before = await _fx.Db(scope).ScoreSnapshots.AsNoTracking().SingleAsync(s => s.ProjectId == w.ProjectId && s.CommitSha == sha);
        Assert.True(SecretsPoints(before) > 0);

        Assert.True((await ApplyAsync(w, w.Lead, TriageAction.FalsePositive)).Success);

        using (var scope = _fx.Scope())
        {
            var after = await _fx.Db(scope).ScoreSnapshots.AsNoTracking().SingleAsync(s => s.ProjectId == w.ProjectId && s.CommitSha == sha);
            Assert.Equal(0, SecretsPoints(after));
            Assert.True(after.Score < before.Score);
        }
    }

    [SkippableFact]
    public async Task A_block_fails_the_gate_names_the_blocker_and_survives_the_finding_disappearing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        await BuildAsync(w);

        // Unverified: the gate counts verified secrets only, so it passes before the block.
        Assert.Equal(GateVerdict.Pass, (await SecretsGateAsync(w)).Verdict);

        var res = await ApplyAsync(w, w.Architect, TriageAction.Block, "leaked in a public fork");
        Assert.True(res.Success, res.Error);

        var gate = await SecretsGateAsync(w);
        Assert.Equal(GateVerdict.Fail, gate.Verdict);
        Assert.Equal("1 blocked secret", gate.Observed);
        Assert.Contains($"blocked by {w.Architect.Login}: leaked in a public fork", gate.Reason);

        // The secret is deleted from the code: the next build does not see it. Deleting it
        // did not un-leak it, so the block still holds.
        await BuildAsync(w, withSecret: false);
        Assert.Equal(GateVerdict.Fail, (await SecretsGateAsync(w)).Verdict);

        // Nothing but a Resolve lifts it.
        Assert.False((await ApplyAsync(w, w.Admin, TriageAction.FalsePositive)).Success);
        Assert.False((await ApplyAsync(w, w.Admin, TriageAction.Reopen)).Success);

        using (var scope = _fx.Scope())
        {
            var view = await scope.ServiceProvider.GetRequiredService<FindingTriageService>().LoadAsync(w.ProjectId, null, "secrets");
            var blocked = Assert.Single(view.BlockedElsewhere);
            Assert.Equal(w.Key.Hash, blocked.Hash);
        }

        Assert.True((await ApplyAsync(w, w.Lead, TriageAction.Resolve, "password rotated 2026-12-08")).Success);
        Assert.Equal(GateVerdict.Pass, (await SecretsGateAsync(w)).Verdict);

        using (var scope = _fx.Scope())
        {
            var trail = await _fx.Db(scope).AuditEntries.AsNoTracking()
                .Where(e => e.ProjectId == w.ProjectId && e.SubjectKind == nameof(FindingTriage))
                .OrderBy(e => e.At).ToListAsync();
            Assert.Equal([AuditActions.FindingBlocked, AuditActions.FindingResolved], trail.Select(e => e.Action));
            Assert.All(trail, e => Assert.Equal(AuditClass.Risk, e.Class));
            Assert.Contains("rotation attested: password rotated 2026-12-08", trail[1].Detail);
        }
    }

    [SkippableFact]
    public async Task A_block_holds_the_gate_even_when_the_gate_is_switched_off()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(gateOn: false);
        await BuildAsync(w);
        Assert.False((await SecretsGateAsync(w)).Enabled);

        Assert.True((await ApplyAsync(w, w.Admin, TriageAction.Block, "do not ship")).Success);

        var gate = await SecretsGateAsync(w);
        Assert.True(gate.Blocks);
        Assert.Contains("the block holds it", gate.Reason);
    }

    [SkippableFact]
    public async Task Who_may_do_what_and_agents_may_not_triage_at_all()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        await BuildAsync(w);

        // LeadDev authors suppressions but cannot harden: no Block.
        var block = await ApplyAsync(w, w.Lead, TriageAction.Block);
        Assert.False(block.Success);
        Assert.True(block.WasDenied);

        // An agent principal (McpTokenService builds them with no user) is refused even
        // with a role that could otherwise dismiss (ADR 0019).
        var agent = Principal.For(Guid.Empty, "agent:test", isAdmin: false, [ProjectRole.InfoSecOfficer]);
        var fp = await ApplyAsync(w, agent, TriageAction.FalsePositive);
        Assert.False(fp.Success);
        Assert.True(fp.WasDenied);
        Assert.Contains("ADR 0019", fp.Error);

        // A reason is required; an action outside the category's set is refused.
        Assert.False((await ApplyAsync(w, w.Admin, TriageAction.FalsePositive, "  ")).Success);
        Assert.False((await ApplyAsync(w, w.Admin, TriageAction.WontFix)).Success);

        using var scope = _fx.Scope();
        Assert.False(await _fx.Db(scope).FindingTriages.AnyAsync(t => t.ProjectId == w.ProjectId));
    }

    [SkippableFact]
    public async Task Acknowledge_keeps_it_counted_and_reopen_brings_a_dismissal_back()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var sha = await BuildAsync(w);

        Assert.True((await ApplyAsync(w, w.Lead, TriageAction.Acknowledge, "known, rotating next sprint", DateTimeOffset.UtcNow.AddDays(14))).Success);
        Assert.Equal(FindingStatus.Open, await StatusOnAsync(w, sha));
        Assert.Equal(1, await UnverifiedSecretsAsync(w, sha));

        Assert.True((await ApplyAsync(w, w.Lead, TriageAction.FalsePositive)).Success);
        Assert.Equal(FindingStatus.Suppressed, await StatusOnAsync(w, sha));

        Assert.True((await ApplyAsync(w, w.Lead, TriageAction.Reopen, "it is real after all")).Success);
        Assert.Equal(FindingStatus.Open, await StatusOnAsync(w, sha));
        Assert.Equal(1, await UnverifiedSecretsAsync(w, sha));

        // And the next build sees it open too.
        var next = await BuildAsync(w);
        Assert.Equal(FindingStatus.Open, await StatusOnAsync(w, next));
    }

    /// <summary>
    /// TFND-276 numbers identical flagged values in one file by occurrence, so the hash a
    /// verdict keys on can carry an ordinal. A mark on the SECOND copy must stay on the
    /// second copy when lines shift, and not leak onto the first.
    /// </summary>
    [SkippableFact]
    public async Task A_mark_on_one_of_two_identical_secrets_stays_on_that_one_across_builds()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        async Task<string> TwoCopiesAsync(int first, int second)
        {
            var sha = Guid.NewGuid().ToString("N") + "00000000";
            var f = await w.Http.PostAsJsonAsync("/ingest/findings", new
            {
                client = w.Client, project = w.Project, version = "2.0." + sha[..6], commitSha = sha, branch = "main",
                scanner = "TruffleHog",
                findings = new[] { first, second }.Select(line => new
                {
                    ruleId = Rule, severity = "High", title = "Potential SQLServer secret", filePath = Path, line, snippet = Preview,
                }),
            });
            Assert.Equal(HttpStatusCode.OK, f.StatusCode);
            return sha;
        }

        async Task<Dictionary<int, (string Hash, FindingStatus Status)>> RowsAsync(string sha)
        {
            using var scope = _fx.Scope();
            return await _fx.Db(scope).Findings.AsNoTracking()
                .Where(f => f.ComponentVersion!.ProjectId == w.ProjectId && f.ComponentVersion.CommitSha == sha)
                .ToDictionaryAsync(f => f.Line!.Value, f => (f.Hash, f.Status));
        }

        var n = await TwoCopiesAsync(10, 20);
        var before = await RowsAsync(n);
        Assert.NotEqual(before[10].Hash, before[20].Hash);

        using (var scope = _fx.Scope())
        {
            var res = await scope.ServiceProvider.GetRequiredService<FindingTriageService>().ApplyAsync(
                w.Lead, w.ProjectId, "secrets", new TriageKey(ScannerKind.TruffleHog, Rule, before[20].Hash),
                TriageAction.FalsePositive, "the second one is a fixture");
            Assert.True(res.Success, res.Error);
        }

        // A line added above both shifts them; neither ordinal changes.
        var next = await RowsAsync(await TwoCopiesAsync(12, 22));
        Assert.Equal(FindingStatus.Open, next[12].Status);
        Assert.Equal(FindingStatus.Suppressed, next[22].Status);
    }

    [SkippableFact]
    public async Task The_hourly_expiry_sweep_does_not_reopen_a_triage_dismissal()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var sha = await BuildAsync(w);
        Assert.True((await ApplyAsync(w, w.Lead, TriageAction.FalsePositive)).Success);

        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>().SweepAsync(DateTimeOffset.UtcNow);

        Assert.Equal(FindingStatus.Suppressed, await StatusOnAsync(w, sha));
    }
}
