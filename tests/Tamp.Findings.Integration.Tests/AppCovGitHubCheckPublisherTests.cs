using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.GitHub;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

// GitHubCheckPublisher driven end to end against a fake HttpMessageHandler (never the network).
//
// TFND-308: the GitHub App is per source host now. These tests configure it on the built-in github.com
// row (restoring it afterwards) or on a GitHub Enterprise Server registered at a fake address, and prove
// two things: github.com checks go out exactly as they did when the App was instance-wide, and an
// Enterprise Server's checks go to ITS API address with ITS App — never github.com's.
[Collection(DatabaseCollection.Name)]
public class AppCovGitHubCheckPublisherTests
{
    private readonly DatabaseFixture _fx;
    public AppCovGitHubCheckPublisherTests(DatabaseFixture fx) => _fx = fx;

    private sealed record Call(HttpMethod Method, Uri Uri, string Path, string? Body, string AuthScheme, string AuthParameter,
        string Accept, string UserAgent, string ApiVersion, string? ContentType);

    private sealed class FakeHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<Call> Calls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
            Calls.Add(new Call(request.Method, request.RequestUri!, request.RequestUri!.AbsolutePath, body,
                request.Headers.Authorization?.Scheme ?? "", request.Headers.Authorization?.Parameter ?? "",
                request.Headers.Accept.ToString(), request.Headers.UserAgent.ToString(),
                string.Join(',', request.Headers.TryGetValues("X-GitHub-Api-Version", out var v) ? v : []),
                request.Content?.Headers.ContentType?.ToString()));
            return respond(request, body);
        }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static HttpResponseMessage Json(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static string NewPem() { using var rsa = RSA.Create(2048); return rsa.ExportPkcs8PrivateKeyPem(); }

    private sealed record World(Guid ProjectId, string Sha, string Client, string Project);

    private async Task<World> SeedAsync(string? repo, bool withPrior = false, bool withBuild = true,
        Guid? hostId = null, string? clientName = null, string? projectName = null, string? sha = null)
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var client = new Client { Name = clientName ?? $"gh client {s}" };
        var project = new Project
        {
            ClientId = client.Id, Name = projectName ?? $"gh/project {s}",
            SourceHostId = repo is null ? null : hostId ?? SourceHost.GitHubComId, RepoPath = repo,
        };
        db.Clients.Add(client);
        db.Projects.Add(project);
        sha ??= $"{s}abcdef0123456789";
        if (withBuild)
            db.ComponentVersions.Add(new ComponentVersion { ProjectId = project.Id, VersionString = "2", CommitSha = sha, BranchName = "feature/x", CreatedAt = DateTimeOffset.UtcNow });
        if (withPrior)
            db.ComponentVersions.Add(new ComponentVersion { ProjectId = project.Id, VersionString = "1", CommitSha = $"{s}prior", BranchName = "main", CreatedAt = DateTimeOffset.UtcNow.AddDays(-2) });
        await db.SaveChangesAsync();
        return new World(project.Id, sha, client.Name, project.Name);
    }

    // The github.com host's App settings (and the instance URL, still instance-wide) for the length of
    // one body, then back exactly as they were.
    private async Task WithGitHubComAsync(Action<SourceHost> mutate, Func<Task> body, string? instanceUrl = null)
    {
        SourceHost original;
        string? originalUrl;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            await Tamp.Findings.Application.SourceHosts.SourceHostService.SeedAsync(db);
            original = await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == SourceHost.GitHubComId);
            var row = await db.SourceHosts.SingleAsync(h => h.Id == SourceHost.GitHubComId);
            mutate(row);
            var settings = await db.InstanceSettings.SingleOrDefaultAsync(x => x.Id == InstanceSettings.SingletonId);
            if (settings is null) { settings = new InstanceSettings(); db.InstanceSettings.Add(settings); }
            originalUrl = settings.InstanceUrl;
            settings.InstanceUrl = instanceUrl;
            await db.SaveChangesAsync();
        }
        try { await body(); }
        finally
        {
            using var scope = _fx.Scope();
            var db = _fx.Db(scope);
            var row = await db.SourceHosts.SingleAsync(h => h.Id == SourceHost.GitHubComId);
            row.Enabled = original.Enabled;
            row.StatusEnabled = original.StatusEnabled;
            row.StatusName = original.StatusName;
            row.GitHubAppId = original.GitHubAppId;
            row.GitHubAppPrivateKeyProtected = original.GitHubAppPrivateKeyProtected;
            row.ApiBaseUrl = original.ApiBaseUrl;
            var settings = await db.InstanceSettings.SingleAsync(x => x.Id == InstanceSettings.SingletonId);
            settings.InstanceUrl = originalUrl;
            await db.SaveChangesAsync();
        }
    }

    private async Task<SourceHost> EnterpriseAsync(Action<SourceHost>? mutate = null)
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var host = new SourceHost
        {
            Name = $"ghe-{s}", Kind = SourceHostKind.GitHubEnterprise, WebBaseUrl = $"https://ghe-{s}.example.test",
        };
        host.ApiBaseUrl = SourceHostApi.DefaultFor(host.Kind, host.WebBaseUrl);
        mutate?.Invoke(host);
        db.SourceHosts.Add(host);
        await db.SaveChangesAsync();
        return host;
    }

    private GitHubCheckPublisher Publisher(IServiceScope scope, FakeHandler handler, TimeProvider? clock = null)
    {
        var sp = scope.ServiceProvider;
        // No base address: the API root comes from the project's host (TFND-308), as it does in the app.
        return new GitHubCheckPublisher(
            sp.GetRequiredService<FindingsDbContext>(), sp.GetRequiredService<RiskInputsBuilder>(),
            sp.GetRequiredService<ProviderSecretProtector>(), sp.GetRequiredService<AuditLog>(),
            new HttpClient(handler), NullLogger<GitHubCheckPublisher>.Instance, clock ?? TimeProvider.System,
            sp.GetRequiredService<ScoringPolicyResolver>());
    }

    private string Protected(string pem)
    {
        using var scope = _fx.Scope();
        return scope.ServiceProvider.GetRequiredService<ProviderSecretProtector>()
            .Protect(ProviderSecretProtector.GitHubAppPurpose, pem);
    }

    private static FakeHandler Happy(string repo, string? token = "ghs_tok") => new((req, _) => req.RequestUri!.AbsolutePath switch
    {
        var p when p.EndsWith($"/repos/{repo}/installation", StringComparison.Ordinal) => Json(HttpStatusCode.OK, """{"id":777}"""),
        var p when p.EndsWith("/app/installations/777/access_tokens", StringComparison.Ordinal) => Json(HttpStatusCode.Created, $$"""{"token":"{{token}}"}"""),
        var p when p.EndsWith($"/repos/{repo}/check-runs", StringComparison.Ordinal) => Json(HttpStatusCode.Created, "{}"),
        _ => Json(HttpStatusCode.NotFound, "{}"),
    });

    private static JsonElement JwtPayload(string jwt) =>
        JsonDocument.Parse(Convert.FromBase64String(Pad(jwt.Split('.')[1].Replace('-', '+').Replace('_', '/')))).RootElement;

    private static string Pad(string s) => s + new string('=', (4 - s.Length % 4) % 4);

    [SkippableFact]
    public async Task Skips_when_disabled_unconfigured_or_unmapped()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var mapped = await SeedAsync("acme/widgets");
        var unmapped = await SeedAsync(null);

        await WithGitHubComAsync(h => h.StatusEnabled = false, async () =>
        {
            using var scope = _fx.Scope();
            var o = await Publisher(scope, new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"))).PublishAsync(mapped.ProjectId, mapped.Sha);
            Assert.False(o.Success);
            Assert.Contains("not enabled on github.com", o.Reason);
        });

        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = null; h.GitHubAppPrivateKeyProtected = null; }, async () =>
        {
            using var scope = _fx.Scope();
            var o = await Publisher(scope, new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"))).PublishAsync(mapped.ProjectId, mapped.Sha);
            Assert.Contains("credentials", o.Reason);
        });

        var prot = Protected(NewPem());
        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "123"; h.GitHubAppPrivateKeyProtected = prot; h.Enabled = false; }, async () =>
        {
            using var scope = _fx.Scope();
            var o = await Publisher(scope, new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"))).PublishAsync(mapped.ProjectId, mapped.Sha);
            Assert.Contains("github.com source host is disabled", o.Reason);
        });

        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "123"; h.GitHubAppPrivateKeyProtected = prot; h.ApiBaseUrl = null; }, async () =>
        {
            using var scope = _fx.Scope();
            var o = await Publisher(scope, new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"))).PublishAsync(mapped.ProjectId, mapped.Sha);
            Assert.Contains("no API address", o.Reason);
        });

        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "123"; h.GitHubAppPrivateKeyProtected = prot; }, async () =>
        {
            using var scope = _fx.Scope();
            var h = new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"));
            var pub = Publisher(scope, h);
            Assert.Contains("not mapped", (await pub.PublishAsync(unmapped.ProjectId, unmapped.Sha)).Reason);
            Assert.Contains("not mapped", (await pub.PublishAsync(Guid.NewGuid(), "x")).Reason);
            var noBuild = await SeedAsync("acme/nobuild", withBuild: false);
            Assert.Contains("No build matching", (await pub.PublishAsync(noBuild.ProjectId, "zzz")).Reason);
            Assert.Empty(h.Calls);
        });
    }

    // A check run is GitHub's API. A project on any other kind of host — a Forgejo here — is skipped
    // before a token is minted or a call made; those kinds get their own publishers in TFND-309.
    [SkippableFact]
    public async Task Skips_a_project_whose_repository_is_not_on_a_github_server()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var forgejo = new SourceHost
        {
            Name = $"pub-forgejo-{Guid.NewGuid():N}", Kind = SourceHostKind.Forgejo,
            WebBaseUrl = $"http://forgejo-{Guid.NewGuid():N}.local", StatusEnabled = true, GitHubAppId = "1",
        };
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            db.SourceHosts.Add(forgejo);
            await db.SaveChangesAsync();
        }
        var w = await SeedAsync("pocketparlour/server", hostId: forgejo.Id);

        var prot = Protected(NewPem());
        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "123"; h.GitHubAppPrivateKeyProtected = prot; }, async () =>
        {
            using var scope = _fx.Scope();
            var h = new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"));
            var o = await Publisher(scope, h).PublishAsync(w.ProjectId, w.Sha);
            Assert.False(o.Success);
            Assert.Contains("GitHub and GitHub Enterprise Server hosts only", o.Reason);
            Assert.Contains(forgejo.Name, o.Reason);
            Assert.Empty(h.Calls);
        });
    }

    [SkippableFact]
    public async Task Undecryptable_key_fails_without_calling_github()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync("acme/widgets");
        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "1"; h.GitHubAppPrivateKeyProtected = "garbage-not-protected"; }, async () =>
        {
            using var scope = _fx.Scope();
            var h = new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"));
            var o = await Publisher(scope, h).PublishAsync(w.ProjectId, w.Sha);
            Assert.False(o.Success);
            Assert.Contains("could not be decrypted", o.Reason);
            Assert.Empty(h.Calls);
        });
    }

    [SkippableFact]
    public async Task Publishes_a_check_run_and_audits_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync("acme/widgets", withPrior: true);
        var prot = Protected(NewPem());
        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "42"; h.GitHubAppPrivateKeyProtected = prot; h.StatusName = "tamp-gate"; }, async () =>
        {
            using var scope = _fx.Scope();
            var h = Happy("acme/widgets");
            var o = await Publisher(scope, h).PublishAsync(w.ProjectId, w.Sha);

            Assert.True(o.Success);
            Assert.NotNull(o.Conclusion);
            Assert.Equal(3, h.Calls.Count);
            var post = h.Calls[2];
            Assert.Equal(HttpMethod.Post, post.Method);
            Assert.Contains("\"name\":\"tamp-gate\"", post.Body);
            Assert.Contains($"\"head_sha\":\"{w.Sha}\"", post.Body);
            Assert.Contains("\"status\":\"completed\"", post.Body);
            Assert.Contains("https://findings.example/c/", post.Body);
            Assert.Contains("/build/", post.Body);
        }, instanceUrl: "https://findings.example/");

        using var verify = _fx.Scope();
        var audits = await _fx.Db(verify).AuditEntries.AsNoTracking().Where(a => a.SubjectId == w.ProjectId && a.Action == "github.check_published").ToListAsync();
        Assert.Single(audits);
    }

    // THE PROOF that moving the App from the instance onto the github.com host changed nothing for
    // github.com projects. The expectations below are what the pre-TFND-308 publisher sent, captured from
    // it on main (instance-wide App id 4242, check name "tamp-gate", the same project, commit and clock):
    // the same three requests, to the same absolute URLs on api.github.com, with the same headers, the
    // same JWT claims and the same check-run body, byte for byte, and the same audit row.
    [SkippableFact]
    public async Task GitHub_com_checks_are_byte_identical_to_the_instance_wide_app()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        const string sha = "0123456789abcdef0123456789abcdef01234567";
        var s = Guid.NewGuid().ToString("N")[..6];
        var w = await SeedAsync("golden/widgets", sha: sha, clientName: $"golden client {s}", projectName: "golden/project");
        var prot = Protected(NewPem());
        var clock = new FixedClock(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));

        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "4242"; h.GitHubAppPrivateKeyProtected = prot; h.StatusName = "tamp-gate"; }, async () =>
        {
            using var scope = _fx.Scope();
            var h = Happy("golden/widgets");
            var o = await Publisher(scope, h, clock).PublishAsync(w.ProjectId, sha);
            Assert.True(o.Success);

            Assert.Equal(
                [
                    (HttpMethod.Get, "https://api.github.com/repos/golden/widgets/installation"),
                    (HttpMethod.Post, "https://api.github.com/app/installations/777/access_tokens"),
                    (HttpMethod.Post, "https://api.github.com/repos/golden/widgets/check-runs"),
                ],
                h.Calls.Select(c => (c.Method, c.Uri.AbsoluteUri)).ToArray());

            // The App JWT: header and claims exactly as before (iat backdated 60 s, exp +9 min, iss = App id).
            foreach (var jwtCall in h.Calls.Take(2))
            {
                Assert.Equal("Bearer", jwtCall.AuthScheme);
                Assert.StartsWith(
                    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3OTY5MDM5NDAsImV4cCI6MTc5NjkwNDU0MCwiaXNzIjoiNDI0MiJ9.",
                    jwtCall.AuthParameter, StringComparison.Ordinal);
                Assert.Null(jwtCall.Body);
            }
            Assert.Equal(("token", "ghs_tok"), (h.Calls[2].AuthScheme, h.Calls[2].AuthParameter));
            Assert.All(h.Calls, c =>
            {
                Assert.Equal("application/vnd.github+json", c.Accept);
                Assert.Equal("tamp.findings", c.UserAgent);
                Assert.Equal("2022-11-28", c.ApiVersion);
            });
            Assert.Equal("application/json; charset=utf-8", h.Calls[2].ContentType);

            // The body, serialised exactly as before: key order, date format, escaping, details link.
            // The verdict text is CheckRunComposer's (unchanged) over whatever this database scores the
            // project at, so it is read back and re-serialised rather than pinned to a score.
            var output = JsonDocument.Parse(h.Calls[2].Body!).RootElement;
            string J(string name, JsonElement e) => JsonSerializer.Serialize(e.GetProperty(name).GetString());
            var expected =
                "{\"name\":\"tamp-gate\",\"head_sha\":\"0123456789abcdef0123456789abcdef01234567\",\"status\":\"completed\","
                + $"\"conclusion\":{J("conclusion", output)},\"completed_at\":\"2026-12-10T12:00:00+00:00\","
                + $"\"details_url\":\"https://findings.example/c/golden%20client%20{s}/p/golden%2Fproject/build/0123456789abcdef0123456789abcdef01234567\","
                + $"\"output\":{{\"title\":{J("title", output.GetProperty("output"))},\"summary\":{J("summary", output.GetProperty("output"))}}}}}";
            Assert.Equal(expected, h.Calls[2].Body);
        }, instanceUrl: "https://findings.example/");

        using var verify = _fx.Scope();
        var audit = await _fx.Db(verify).AuditEntries.AsNoTracking()
            .SingleAsync(a => a.SubjectId == w.ProjectId && a.Action == "github.check_published");
        Assert.Equal(AuditClass.Other, audit.Class);
        Assert.Equal("github-app", audit.ActorLogin);
        Assert.StartsWith("success on golden/widgets@0123456789ab: ", audit.Detail, StringComparison.Ordinal);
    }

    // A GitHub Enterprise Server at a fake address: the same flow against ITS API root ({web}/api/v3/),
    // signed as ITS App. github.com's App is configured at the same time and must not be touched.
    [SkippableFact]
    public async Task Publishes_to_a_github_enterprise_server_with_its_own_app_and_api_base()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var gheProt = Protected(NewPem());
        var ghe = await EnterpriseAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "7"; h.GitHubAppPrivateKeyProtected = gheProt; h.StatusName = "corp-gate"; });
        var w = await SeedAsync("platform/api", hostId: ghe.Id);
        var dotcomProt = Protected(NewPem());

        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "4242"; h.GitHubAppPrivateKeyProtected = dotcomProt; }, async () =>
        {
            using var scope = _fx.Scope();
            var h = Happy("platform/api", token: "ghs_enterprise");
            var o = await Publisher(scope, h).PublishAsync(w.ProjectId, w.Sha);

            Assert.True(o.Success, o.Reason);
            var api = $"{ghe.WebBaseUrl}/api/v3/";
            Assert.Equal(
                [$"{api}repos/platform/api/installation", $"{api}app/installations/777/access_tokens", $"{api}repos/platform/api/check-runs"],
                h.Calls.Select(c => c.Uri.AbsoluteUri).ToArray());
            Assert.DoesNotContain(h.Calls, c => c.Uri.Host.EndsWith("github.com", StringComparison.Ordinal));

            // Signed as the Enterprise App, not github.com's.
            Assert.Equal("7", JwtPayload(h.Calls[0].AuthParameter).GetProperty("iss").GetString());
            Assert.Equal(("token", "ghs_enterprise"), (h.Calls[2].AuthScheme, h.Calls[2].AuthParameter));
            Assert.Contains("\"name\":\"corp-gate\"", h.Calls[2].Body);
            Assert.All(h.Calls, c => Assert.Equal("2022-11-28", c.ApiVersion));
        });

        using var verify = _fx.Scope();
        var audit = await _fx.Db(verify).AuditEntries.AsNoTracking()
            .SingleAsync(a => a.SubjectId == w.ProjectId && a.Action == "github.check_published");
        Assert.Contains($"{ghe.Name}:platform/api@", audit.Detail);
    }

    // An Enterprise Server whose API was put somewhere other than the default — the operator's edit is
    // the address used, and its path is kept (a relative path must not be resolved from the origin).
    [SkippableFact]
    public async Task An_edited_api_base_is_used_verbatim()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var prot = Protected(NewPem());
        var ghe = await EnterpriseAsync(h =>
        {
            h.StatusEnabled = true; h.GitHubAppId = "8"; h.GitHubAppPrivateKeyProtected = prot;
            h.ApiBaseUrl = "https://proxy.example.test/github/api/v3/";
        });
        var w = await SeedAsync("team/repo", hostId: ghe.Id);

        using var scope = _fx.Scope();
        var h = Happy("team/repo");
        Assert.True((await Publisher(scope, h).PublishAsync(w.ProjectId, w.Sha)).Success);
        Assert.Equal("https://proxy.example.test/github/api/v3/repos/team/repo/installation", h.Calls[0].Uri.AbsoluteUri);
    }

    [SkippableFact]
    public async Task An_enterprise_server_without_its_own_app_publishes_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        // github.com has an App and checks on; the Enterprise host has neither. github.com's App must not
        // stand in for it.
        var ghe = await EnterpriseAsync();
        var w = await SeedAsync("platform/api", hostId: ghe.Id);
        var prot = Protected(NewPem());

        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "4242"; h.GitHubAppPrivateKeyProtected = prot; }, async () =>
        {
            using var scope = _fx.Scope();
            var h = new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"));
            var o = await Publisher(scope, h).PublishAsync(w.ProjectId, w.Sha);
            Assert.False(o.Success);
            Assert.Contains($"not enabled on {ghe.Name}", o.Reason);
            Assert.Empty(h.Calls);
        });

        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var row = await db.SourceHosts.SingleAsync(x => x.Id == ghe.Id);
            row.StatusEnabled = true;   // switched on with no credentials (only possible behind the service's back)
            await db.SaveChangesAsync();
        }
        using (var scope = _fx.Scope())
        {
            var h = new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"));
            var o = await Publisher(scope, h).PublishAsync(w.ProjectId, w.Sha);
            Assert.Contains($"No GitHub App credentials are configured on {ghe.Name}", o.Reason);
            Assert.Empty(h.Calls);
        }
    }

    [SkippableFact]
    public async Task Reports_not_installed_and_unreachable_and_mint_failures()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync("acme/widgets");
        var prot = Protected(NewPem());
        await WithGitHubComAsync(h => { h.StatusEnabled = true; h.GitHubAppId = "42"; h.GitHubAppPrivateKeyProtected = prot; }, async () =>
        {
            using var scope = _fx.Scope();
            var o1 = await Publisher(scope, new FakeHandler((_, _) => Json(HttpStatusCode.NotFound, "{}"))).PublishAsync(w.ProjectId, w.Sha);
            Assert.Contains("not installed", o1.Reason);

            var o2 = await Publisher(scope, new FakeHandler((_, _) => throw new HttpRequestException("down"))).PublishAsync(w.ProjectId, w.Sha);
            Assert.Contains("unreachable", o2.Reason);

            var o3 = await Publisher(scope, new FakeHandler((req, _) => req.RequestUri!.AbsolutePath.EndsWith("installation", StringComparison.Ordinal)
                ? Json(HttpStatusCode.OK, """{"id":1}""") : Json(HttpStatusCode.Forbidden, "{}"))).PublishAsync(w.ProjectId, w.Sha);
            Assert.Contains("unreachable", o3.Reason);
        });
    }
}
