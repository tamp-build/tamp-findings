using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.GitHub;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Application.WriteBack;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

// TFND-309: CommitStatusService end to end — a real project, build and host row in the database, the
// token sealed under the provider-secret key ring, and a stub HttpMessageHandler where the git server
// would be (never the network). For each of the four kinds: the exact request that leaves, the outcome,
// and the audit row. Then everything that must NOT become a failed ingest: refusals (401, 403, 404), a
// timeout, an unreachable server, an undecryptable token — each logged, audited and returned, never thrown.
[Collection(DatabaseCollection.Name)]
public class CommitStatusServiceTests
{
    private readonly DatabaseFixture _fx;
    public CommitStatusServiceTests(DatabaseFixture fx) => _fx = fx;

    private sealed record Call(HttpMethod Method, string Uri, string? Authorization, string? PrivateToken, string? Body);

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<Call> Calls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls.Add(new Call(request.Method, request.RequestUri!.AbsoluteUri,
                request.Headers.Authorization?.ToString(),
                request.Headers.TryGetValues("PRIVATE-TOKEN", out var t) ? string.Join(',', t) : null,
                request.Content is null ? null : await request.Content.ReadAsStringAsync(ct)));
            return respond(request);
        }
    }

    private static FakeHandler Answer(HttpStatusCode code, string body = "") =>
        new(_ => new HttpResponseMessage(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") });

    private sealed record World(Guid ProjectId, Guid HostId, string HostName, string Web, string Sha, string Client, string Project);

    private string Seal(string token)
    {
        using var scope = _fx.Scope();
        return scope.ServiceProvider.GetRequiredService<ProviderSecretProtector>()
            .Protect(ProviderSecretProtector.StatusTokenPurpose, token);
    }

    private async Task<World> SeedAsync(SourceHostKind kind, string repo, Action<SourceHost>? mutate = null, string? token = "tok-secret")
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var host = new SourceHost
        {
            Name = $"{kind}-{s}", Kind = kind, WebBaseUrl = $"https://{kind.ToString().ToLowerInvariant()}-{s}.corp.test",
            StatusEnabled = true, StatusName = "tamp-gate",
        };
        host.ApiBaseUrl = SourceHostApi.DefaultFor(kind, host.WebBaseUrl);
        host.StatusCredentialProtected = token is null ? null : Seal(token);
        mutate?.Invoke(host);
        var client = new Client { Name = $"status client {s}" };
        var project = new Project { ClientId = client.Id, Name = $"status project {s}", SourceHostId = host.Id, RepoPath = repo };
        var sha = $"{s}0123456789abcdef0123456789abcdef";
        db.SourceHosts.Add(host);
        db.Clients.Add(client);
        db.Projects.Add(project);
        db.ComponentVersions.Add(new ComponentVersion { ProjectId = project.Id, VersionString = "1", CommitSha = sha, BranchName = "main", CreatedAt = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync();
        return new World(project.Id, host.Id, host.Name, host.WebBaseUrl, sha, client.Name, project.Name);
    }

    // The instance URL is instance-wide: set for the length of one body, then put back.
    private async Task WithInstanceUrlAsync(string? url, Func<Task> body)
    {
        string? original;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var settings = await db.InstanceSettings.SingleOrDefaultAsync(x => x.Id == InstanceSettings.SingletonId);
            if (settings is null) { settings = new InstanceSettings(); db.InstanceSettings.Add(settings); }
            original = settings.InstanceUrl;
            settings.InstanceUrl = url;
            await db.SaveChangesAsync();
        }
        try { await body(); }
        finally
        {
            using var scope = _fx.Scope();
            var db = _fx.Db(scope);
            (await db.InstanceSettings.SingleAsync(x => x.Id == InstanceSettings.SingletonId)).InstanceUrl = original;
            await db.SaveChangesAsync();
        }
    }

    private static CommitStatusService Service(IServiceScope scope, HttpMessageHandler handler)
    {
        var sp = scope.ServiceProvider;
        return new CommitStatusService(
            sp.GetRequiredService<FindingsDbContext>(), sp.GetRequiredService<RiskInputsBuilder>(),
            sp.GetRequiredService<ScoringPolicyResolver>(), sp.GetRequiredService<ProviderSecretProtector>(),
            sp.GetRequiredService<AuditLog>(), new HttpClient(handler), NullLogger<CommitStatusService>.Instance);
    }

    private async Task<List<AuditEntry>> AuditsAsync(Guid projectId)
    {
        using var scope = _fx.Scope();
        return await _fx.Db(scope).AuditEntries.AsNoTracking()
            .Where(a => a.SubjectId == projectId).OrderBy(a => a.At).ToListAsync();
    }

    // ---- One end-to-end publish per kind ------------------------------------------------------------

    public static TheoryData<SourceHostKind, string, string, string?, string?> Kinds => new()
    {
        // kind, repo path, URL after the host's web address, Authorization, PRIVATE-TOKEN
        { SourceHostKind.Forgejo, "pocketparlour/server", "/api/v1/repos/pocketparlour/server/statuses/{sha}", "token tok-secret", null },
        { SourceHostKind.GitLab, "platform/team/widgets", "/api/v4/projects/platform%2Fteam%2Fwidgets/statuses/{sha}", null, "tok-secret" },
        { SourceHostKind.AzureDevOps, "DefaultCollection/Fabrikam/web", "/DefaultCollection/Fabrikam/_apis/git/repositories/web/commits/{sha}/statuses?api-version=6.0",
            "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(":tok-secret")), null },
        { SourceHostKind.BitbucketDataCenter, "PLAT/widgets", "/rest/api/latest/projects/PLAT/repos/widgets/commits/{sha}/builds", "Bearer tok-secret", null },
    };

    [SkippableTheory]
    [MemberData(nameof(Kinds))]
    public async Task Publishes_a_commit_status_to_each_kind_and_audits_it(
        SourceHostKind kind, string repo, string path, string? authorization, string? privateToken)
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(kind, repo);
        var web = w.Web;

        await WithInstanceUrlAsync("https://findings.example/", async () =>
        {
            using var scope = _fx.Scope();
            var h = Answer(kind == SourceHostKind.BitbucketDataCenter ? HttpStatusCode.NoContent : HttpStatusCode.Created);
            var outcome = await Service(scope, h).PublishAsync(w.ProjectId, w.Sha);

            Assert.True(outcome.Success, outcome.Reason);
            var call = Assert.Single(h.Calls);
            Assert.Equal(HttpMethod.Post, call.Method);
            Assert.Equal(web + path.Replace("{sha}", w.Sha, StringComparison.Ordinal), call.Uri);
            Assert.Equal(authorization, call.Authorization);
            Assert.Equal(privateToken, call.PrivateToken);

            // The body: the host's status name, the state for this build, the one-line description and the
            // SAME details link a GitHub check run gets.
            var link = $"https://findings.example/c/{Uri.EscapeDataString(w.Client)}/p/{Uri.EscapeDataString(w.Project)}/build/{w.Sha}";
            var body = JsonDocument.Parse(call.Body!).RootElement;
            var state = CommitStatusPublishers.For(kind)!.State(StatusVerdict.Success);
            Assert.Equal(state, outcome.Conclusion);
            Assert.Equal(state, body.GetProperty("state").GetString());
            Assert.Contains("No acceptance gates configured", body.GetProperty("description").GetString(), StringComparison.Ordinal);
            switch (kind)
            {
                case SourceHostKind.Forgejo:
                    Assert.Equal("tamp-gate", body.GetProperty("context").GetString());
                    Assert.Equal(link, body.GetProperty("target_url").GetString());
                    break;
                case SourceHostKind.GitLab:
                    Assert.Equal("tamp-gate", body.GetProperty("name").GetString());
                    Assert.Equal(link, body.GetProperty("target_url").GetString());
                    break;
                case SourceHostKind.AzureDevOps:
                    Assert.Equal("tamp-gate", body.GetProperty("context").GetProperty("name").GetString());
                    Assert.Equal(link, body.GetProperty("targetUrl").GetString());
                    break;
                default:
                    Assert.Equal("tamp-gate", body.GetProperty("key").GetString());
                    Assert.Equal("tamp-gate", body.GetProperty("name").GetString());
                    Assert.Equal(link, body.GetProperty("url").GetString());
                    break;
            }
        });

        var audit = Assert.Single(await AuditsAsync(w.ProjectId));
        Assert.Equal(AuditActions.CommitStatusPublished, audit.Action);
        Assert.Equal(AuditClass.Other, audit.Class);
        Assert.Equal("source-host-status", audit.ActorLogin);
        Assert.StartsWith($"{CommitStatusPublishers.For(kind)!.State(StatusVerdict.Success)} on {w.HostName}:{repo}@{w.Sha[..12]}: ",
            audit.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("tok-secret", audit.Detail, StringComparison.Ordinal);
    }

    // A gate that could not be answered blocks on the commit — Forgejo's "error", never "success" —
    // through the same evaluation the GitHub check uses.
    [SkippableFact]
    public async Task An_unanswerable_gate_posts_an_error_not_a_success()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.Forgejo, "acme/widgets");
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var project = await db.Projects.SingleAsync(p => p.Id == w.ProjectId);
            // Critical SAST enabled on a build that ran no SAST scanner: Unknown, which blocks.
            project.GatesConfig = new Tamp.Findings.Domain.Risk.ProjectGatesConfig
            {
                Gates = { [Tamp.Findings.Domain.Risk.GateKeys.CriticalSast] = new Tamp.Findings.Domain.Risk.GateConfig { Enabled = true } },
            };
            await db.SaveChangesAsync();
        }

        using var s = _fx.Scope();
        var h = Answer(HttpStatusCode.Created);
        var outcome = await Service(s, h).PublishAsync(w.ProjectId, w.Sha);

        Assert.True(outcome.Success, outcome.Reason);
        Assert.Equal("error", outcome.Conclusion);
        var body = JsonDocument.Parse(h.Calls.Single().Body!).RootElement;
        Assert.Equal("error", body.GetProperty("state").GetString());
        Assert.StartsWith("1 gate could not be answered", body.GetProperty("description").GetString(), StringComparison.Ordinal);
        // No instance URL on this instance: no link, rather than a guessed one.
        Assert.False(body.TryGetProperty("target_url", out _));
    }

    // ---- Configuration: skipped, no request --------------------------------------------------------

    [SkippableFact]
    public async Task Skips_without_a_request_until_everything_needed_is_there()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var off = await SeedAsync(SourceHostKind.Forgejo, "a/b", h => h.StatusEnabled = false);
        var noToken = await SeedAsync(SourceHostKind.GitLab, "a/b", token: null);
        var disabled = await SeedAsync(SourceHostKind.AzureDevOps, "c/p/r", h => h.Enabled = false);
        var noApi = await SeedAsync(SourceHostKind.BitbucketDataCenter, "K/r", h => h.ApiBaseUrl = null);
        var badPath = await SeedAsync(SourceHostKind.Forgejo, "only-one-segment");

        using var scope = _fx.Scope();
        var h = Answer(HttpStatusCode.Created);
        var service = Service(scope, h);

        Assert.Contains($"not enabled on {off.HostName}", (await service.PublishAsync(off.ProjectId, off.Sha)).Reason);
        Assert.Contains($"No status token is stored on {noToken.HostName}", (await service.PublishAsync(noToken.ProjectId, noToken.Sha)).Reason);
        Assert.Contains("source host is disabled", (await service.PublishAsync(disabled.ProjectId, disabled.Sha)).Reason);
        Assert.Contains("has no API address", (await service.PublishAsync(noApi.ProjectId, noApi.Sha)).Reason);
        Assert.Contains("is not a Forgejo repository path", (await service.PublishAsync(badPath.ProjectId, badPath.Sha)).Reason);
        Assert.Contains("not mapped", (await service.PublishAsync(Guid.NewGuid(), "x")).Reason);

        Assert.Empty(h.Calls);
    }

    [SkippableFact]
    public async Task A_github_host_is_not_the_status_services_to_post_to()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.GitHubEnterprise, "org/repo");
        using var scope = _fx.Scope();
        var h = Answer(HttpStatusCode.Created);
        var outcome = await Service(scope, h).PublishAsync(w.ProjectId, w.Sha);
        Assert.Contains("takes no commit status", outcome.Reason);
        Assert.Empty(h.Calls);
    }

    [SkippableFact]
    public async Task No_build_for_the_commit_is_skipped()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.Forgejo, "a/b");
        using var scope = _fx.Scope();
        var h = Answer(HttpStatusCode.Created);
        Assert.Contains("No build matching", (await Service(scope, h).PublishAsync(w.ProjectId, "deadbeef")).Reason);
        Assert.Empty(h.Calls);
    }

    // ---- Failures: logged, audited, returned — never thrown ------------------------------------

    [SkippableTheory]
    [InlineData(HttpStatusCode.Unauthorized, "answered 401", "refused")]
    [InlineData(HttpStatusCode.Forbidden, "answered 403", "scope")]
    [InlineData(HttpStatusCode.NotFound, "answered 404", "not found")]
    [InlineData(HttpStatusCode.InternalServerError, "answered 500", "500")]
    public async Task A_refusal_is_a_failed_outcome_and_an_audit_row(HttpStatusCode code, string said, string hint)
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.GitLab, "a/b");
        using (var scope = _fx.Scope())
        {
            var outcome = await Service(scope, Answer(code, """{"message":"401 Unauthorized"}""")).PublishAsync(w.ProjectId, w.Sha);
            Assert.False(outcome.Success);
            Assert.Contains(said, outcome.Reason);
            Assert.Contains(hint, outcome.Reason);
        }

        var audit = Assert.Single(await AuditsAsync(w.ProjectId));
        Assert.Equal(AuditActions.CommitStatusFailed, audit.Action);
        Assert.Equal(AuditClass.Other, audit.Class);
        Assert.StartsWith($"{w.HostName}:a/b@{w.Sha[..12]}: {w.HostName} {said}", audit.Detail, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_timeout_and_an_unreachable_server_are_failed_outcomes_not_exceptions()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.BitbucketDataCenter, "K/r");

        await WithInstanceUrlAsync("https://findings.example", async () =>
        {
            using var scope = _fx.Scope();
            var timedOut = await Service(scope, new FakeHandler(_ => throw new TaskCanceledException("timeout")))
                .PublishAsync(w.ProjectId, w.Sha);
            Assert.False(timedOut.Success);
            Assert.Contains("did not answer in time", timedOut.Reason);

            var down = await Service(scope, new FakeHandler(_ => throw new HttpRequestException("No such host is known.")))
                .PublishAsync(w.ProjectId, w.Sha);
            Assert.False(down.Success);
            Assert.Contains("was unreachable: No such host is known.", down.Reason);
        });

        var audits = await AuditsAsync(w.ProjectId);
        Assert.Equal([AuditActions.CommitStatusFailed, AuditActions.CommitStatusFailed], audits.Select(a => a.Action).ToArray());
    }

    // A shutdown is not a timeout: it goes back to the worker, which stops cleanly.
    [SkippableFact]
    public async Task A_cancelled_caller_is_not_swallowed()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.Forgejo, "a/b");
        using var cts = new CancellationTokenSource();
        using var scope = _fx.Scope();
        var service = Service(scope, new FakeHandler(_ => { cts.Cancel(); throw new TaskCanceledException(); }));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.PublishAsync(w.ProjectId, w.Sha, cts.Token));
    }

    [SkippableFact]
    public async Task An_undecryptable_token_fails_loudly_without_a_request()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.Forgejo, "a/b", h => h.StatusCredentialProtected = "garbage-not-protected");
        using (var scope = _fx.Scope())
        {
            var h = Answer(HttpStatusCode.Created);
            var outcome = await Service(scope, h).PublishAsync(w.ProjectId, w.Sha);
            Assert.False(outcome.Success);
            Assert.Contains("could not be decrypted", outcome.Reason);
            Assert.Empty(h.Calls);
        }
        Assert.Equal(AuditActions.CommitStatusFailed, Assert.Single(await AuditsAsync(w.ProjectId)).Action);
    }

    // A GitHub App key sealed under ITS purpose cannot be opened as a status token: the purposes are
    // separate key derivations, so a mixed-up column fails instead of sending something.
    [SkippableFact]
    public async Task A_ciphertext_from_another_purpose_does_not_open_as_a_status_token()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        string wrong;
        using (var scope = _fx.Scope())
            wrong = scope.ServiceProvider.GetRequiredService<ProviderSecretProtector>().Protect(ProviderSecretProtector.GitHubAppPurpose, "tok");
        var w = await SeedAsync(SourceHostKind.GitLab, "a/b", h => h.StatusCredentialProtected = wrong);

        using var s = _fx.Scope();
        var h = Answer(HttpStatusCode.Created);
        Assert.Contains("could not be decrypted", (await Service(s, h).PublishAsync(w.ProjectId, w.Sha)).Reason);
        Assert.Empty(h.Calls);
    }

    [SkippableFact]
    public async Task Bitbucket_without_an_instance_url_is_a_failed_outcome_with_the_fix()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync(SourceHostKind.BitbucketDataCenter, "K/r");
        await WithInstanceUrlAsync(null, async () =>
        {
            using var scope = _fx.Scope();
            var h = Answer(HttpStatusCode.NoContent);
            var outcome = await Service(scope, h).PublishAsync(w.ProjectId, w.Sha);
            Assert.False(outcome.Success);
            Assert.Contains("Instance settings", outcome.Reason);
            Assert.Empty(h.Calls);
        });
        Assert.Equal(AuditActions.CommitStatusFailed, Assert.Single(await AuditsAsync(w.ProjectId)).Action);
    }

    // ---- The dispatcher the check queue calls ---------------------------------------------------

    [SkippableFact]
    public async Task The_dispatcher_sends_status_kinds_to_the_status_service_and_the_rest_to_github()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var forgejo = await SeedAsync(SourceHostKind.Forgejo, "a/b", h => h.StatusEnabled = false);
        var ghe = await SeedAsync(SourceHostKind.GitHubEnterprise, "org/repo");

        using var scope = _fx.Scope();
        var dispatcher = scope.ServiceProvider.GetRequiredService<StatusPublishDispatcher>();

        // Configuration skips, so neither reaches a network: the reason says which path answered.
        Assert.Contains("Commit statuses are not enabled", (await dispatcher.PublishAsync(forgejo.ProjectId, forgejo.Sha)).Reason);
        Assert.Contains("No GitHub App credentials", (await dispatcher.PublishAsync(ghe.ProjectId, ghe.Sha)).Reason);
        Assert.Contains("not mapped", (await dispatcher.PublishAsync(Guid.NewGuid(), "x")).Reason);
    }
}
