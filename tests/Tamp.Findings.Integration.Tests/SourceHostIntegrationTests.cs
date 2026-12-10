using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Api.Endpoints;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Code;
using Tamp.Findings.Application.History;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.SourceHosts;
using Tamp.Findings.Application.Triage;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

// TFND-307 (ADR 0020): the source-host registry, end to end against Postgres — the admin service and
// its HTTP surface, a project mapped by a pasted URL, the three link sites reading the project's host,
// and the CI-run link's http allowance. Every host here has a unique name and address, because the
// registry is instance-wide and these tests share one database with every other test.
[Collection(DatabaseCollection.Name)]
public class SourceHostIntegrationTests
{
    private readonly DatabaseFixture _fx;
    public SourceHostIntegrationTests(DatabaseFixture fx) => _fx = fx;

    private static string S() => Guid.NewGuid().ToString("N")[..10];

    private static SourceHostDraft Forgejo(string s, bool enabled = true) =>
        new($"Lab Forgejo {s}", SourceHostKind.Forgejo, $"http://git-{s}.home.local/", enabled);

    // ---- the registry ------------------------------------------------------------------------

    [SkippableFact]
    public async Task An_admin_adds_edits_disables_and_deletes_a_host_and_each_change_is_audited_as_access()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();

        var added = await hosts.SaveAsync(actors.Admin, null, Forgejo(s));
        Assert.True(added.Success, added.Error);
        var row = (await hosts.ListAsync()).Single(h => h.Id == added.Value);
        // Normalised address, and the kind's default runner roots when none were given.
        Assert.Equal($"http://git-{s}.home.local", row.WebBaseUrl);
        Assert.Equal(RunnerRoots.Defaults(SourceHostKind.Forgejo), row.RunnerRoots);
        Assert.False(row.IsBuiltIn);
        Assert.Equal(0, row.ProjectCount);

        var renamed = await hosts.SaveAsync(actors.Admin, added.Value,
            Forgejo(s) with { Name = $"Forgejo {s}", RunnerRoots = ["/srv/ci/*/*/"] });
        Assert.True(renamed.Success, renamed.Error);
        var disabled = await hosts.SaveAsync(actors.Admin, added.Value,
            Forgejo(s, enabled: false) with { Name = $"Forgejo {s}" });
        Assert.True(disabled.Success, disabled.Error);
        Assert.Equal(["/srv/ci/*/*/"], (await hosts.ListAsync()).Single(h => h.Id == added.Value).RunnerRoots);   // null = unchanged

        Assert.True((await hosts.DeleteAsync(actors.Admin, added.Value)).Value);
        Assert.DoesNotContain(await hosts.ListAsync(), h => h.Id == added.Value);

        var audit = await db.AuditEntries.AsNoTracking()
            .Where(a => a.SubjectId == added.Value).OrderBy(a => a.At).ToListAsync();
        Assert.Equal(
            [AuditActions.SourceHostAdded, AuditActions.SourceHostUpdated, AuditActions.SourceHostUpdated, AuditActions.SourceHostRemoved],
            audit.Select(a => a.Action));
        Assert.All(audit, a => Assert.Equal(AuditClass.Access, a.Class));
        Assert.Contains($"http://git-{s}.home.local", audit[0].Detail);
        Assert.Contains("→", audit[1].Detail);
        Assert.Equal($"Forgejo {s} DISABLED", audit[2].Detail);
    }

    [SkippableFact]
    public async Task Only_an_instance_administrator_may_change_the_registry()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();

        // The same gate as users and identity providers (AssignRoles at instance scope). No role can be
        // granted at instance scope, so outside IsAdmin nobody holds it there.
        Assert.True((await hosts.SaveAsync(actors.Lead, null, Forgejo(S()))).WasDenied);
        Assert.True((await hosts.SaveAsync(actors.Viewer, null, Forgejo(S()))).WasDenied);
        Assert.True((await hosts.DeleteAsync(actors.Viewer, SourceHost.GitHubComId)).WasDenied);
    }

    [SkippableFact]
    public async Task Github_com_is_built_in_permanent_and_the_only_host_of_its_kind()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();

        // Seeded at startup (and idempotently re-seeded).
        await SourceHostService.SeedAsync(db);
        var github = (await hosts.ListAsync()).Single(h => h.Id == SourceHost.GitHubComId);
        Assert.Equal(("github.com", SourceHostKind.GitHub, "https://github.com", true), (github.Name, github.Kind, github.WebBaseUrl, github.IsBuiltIn));
        Assert.Equal(["/home/runner/work/*/*/"], github.RunnerRoots);
        Assert.Equal(1, await db.SourceHosts.CountAsync(h => h.Kind == SourceHostKind.GitHub));

        Assert.False((await hosts.DeleteAsync(actors.Admin, SourceHost.GitHubComId)).Success);
        var moved = await hosts.SaveAsync(actors.Admin, SourceHost.GitHubComId,
            new SourceHostDraft("github.com", SourceHostKind.GitHub, "https://github.example.com"));
        Assert.Contains("built in", moved.Error);
        var second = await hosts.SaveAsync(actors.Admin, null,
            new SourceHostDraft($"another github {S()}", SourceHostKind.GitHub, $"https://gh-{S()}.example.com"));
        Assert.Contains("GitHub Enterprise", second.Error);
    }

    [SkippableFact]
    public async Task A_host_in_use_cannot_be_deleted_or_change_kind()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();
        var id = (await hosts.SaveAsync(actors.Admin, null, Forgejo(s))).Value;
        var (_, project) = await AppCovSeed.ClientProjectAsync(db, "sh-inuse");
        (project.SourceHostId, project.RepoPath) = (id, "pp/server");
        await db.SaveChangesAsync();

        var delete = await hosts.DeleteAsync(actors.Admin, id);
        Assert.False(delete.Success);
        Assert.Contains("1 project links", delete.Error);
        var rekind = await hosts.SaveAsync(actors.Admin, id, Forgejo(s) with { Kind = SourceHostKind.GitLab });
        Assert.Contains("kind cannot change", rekind.Error);
        Assert.Equal(1, (await hosts.ListAsync()).Single(h => h.Id == id).ProjectCount);
    }

    [SkippableTheory]
    [InlineData("", SourceHostKind.Forgejo, "http://x-{s}.local", null, "name")]
    [InlineData("dup", SourceHostKind.Forgejo, "https://github.com/", null, "already uses")]
    [InlineData("github.com", SourceHostKind.Forgejo, "http://y-{s}.local", null, "already uses")]
    [InlineData("bad url", SourceHostKind.Forgejo, "git.example.com", null, "absolute")]
    [InlineData("generic, no template", SourceHostKind.Generic, "https://g-{s}.example", null, "file template")]
    [InlineData("generic, off-host", SourceHostKind.Generic, "https://g-{s}.example", "https://evil.example/{repo}/{path}", "this host")]
    [InlineData("template on forgejo", SourceHostKind.Forgejo, "https://f-{s}.example", "https://f-{s}.example/{repo}", "Generic kind")]
    public async Task Invalid_hosts_are_refused_with_a_reason(
        string name, SourceHostKind kind, string webBase, string? fileTemplate, string error)
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();

        var result = await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft(
            name.Length == 0 ? "" : $"{name} {(name == "github.com" ? "" : s)}".Trim(), kind,
            webBase.Replace("{s}", s), FileTemplate: fileTemplate?.Replace("{s}", s)));

        Assert.False(result.Success);
        Assert.False(result.WasDenied);
        Assert.Contains(error, result.Error, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task Bad_runner_roots_are_refused()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();

        var relative = await hosts.SaveAsync(actors.Admin, null, Forgejo(S()) with { RunnerRoots = ["workspace/"] });
        Assert.Contains("absolute", relative.Error);
        var tooMany = await hosts.SaveAsync(actors.Admin, null,
            Forgejo(S()) with { RunnerRoots = Enumerable.Range(0, 17).Select(i => $"/r{i}/").ToArray() });
        Assert.Contains("At most", tooMany.Error);
    }

    [SkippableFact]
    public async Task A_generic_host_keeps_its_templates()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();
        var b = $"https://cgit-{s}.example";

        var saved = await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft($"cgit {s}", SourceHostKind.Generic, b,
            FileTemplate: b + "/{repo}/tree/{path}?id={sha}#n{line}", CommitTemplate: b + "/{repo}/commit/?id={sha}",
            CompareTemplate: b + "/{repo}/diff/?id={to}&id2={from}"));
        Assert.True(saved.Success, saved.Error);
        var row = (await hosts.ListAsync()).Single(h => h.Id == saved.Value);
        Assert.Equal(b + "/{repo}/commit/?id={sha}", row.CommitTemplate);
        Assert.Empty(row.RunnerRoots);
    }

    // ---- a project on a non-GitHub host, through every link site -------------------------------

    private sealed record Mapped(Guid HostId, Guid ProjectId, string Base, string Sha);

    private async Task<Mapped> MapToForgejoAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var s = S();
        var hostId = (await scope.ServiceProvider.GetRequiredService<SourceHostService>()
            .SaveAsync(actors.Admin, null, Forgejo(s))).Value;
        var (client, project) = await AppCovSeed.ClientProjectAsync(db, "sh-links");

        // A person pastes the repository's browser URL; it resolves to the registered host.
        var saved = await scope.ServiceProvider.GetRequiredService<ProjectSettingsService>().SaveRepositoryAsync(
            actors.Admin, ScopeTarget.Project(client.Id, project.Id), project.Id,
            $"http://git-{s}.home.local/pocketparlour/server/src/branch/main/README.md");
        Assert.True(saved.Success, saved.Error);

        var sha = (Guid.NewGuid().ToString("N") + "00000000")[..40];
        var cv = await AppCovSeed.BuildAsync(db, project.Id, sha);
        db.Findings.AddRange(
            new Finding
            {
                ComponentVersionId = cv.Id, Hash = "sast-" + s, Scanner = ScannerKind.OpenGrep, RuleId = "R1",
                Severity = Severity.High, Title = "t", FilePath = "src/Api/Program.cs", Line = 12,
            },
            new Finding
            {
                ComponentVersionId = cv.Id, Hash = "secret-" + s, Scanner = ScannerKind.TruffleHog, RuleId = "AWS",
                Severity = Severity.High, Title = "secret", FilePath = "/workspace/pocketparlour/server/appsettings.json",
                Line = 4, SubCategory = "secret",
            });
        await db.SaveChangesAsync();
        return new Mapped(hostId, project.Id, $"http://git-{s}.home.local", sha);
    }

    [SkippableFact]
    public async Task A_forgejo_project_links_to_the_file_line_and_change_on_its_forgejo()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var m = await MapToForgejoAsync();
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);

        var repo = await scope.ServiceProvider.GetRequiredService<ProjectSettingsService>().RepositoryAsync(m.ProjectId);
        Assert.Equal(("pocketparlour/server", $"{m.Base}/pocketparlour/server", SourceHostKind.Forgejo), (repo!.RepoPath, repo.Url, repo.Kind));

        // The SAST code view.
        var sast = await db.Findings.AsNoTracking().SingleAsync(f => f.Hash.StartsWith("sast-") && f.ComponentVersion!.ProjectId == m.ProjectId);
        var code = await scope.ServiceProvider.GetRequiredService<FindingCodeQuery>().LoadAsync(m.ProjectId, sast.Id);
        Assert.Equal($"{m.Base}/pocketparlour/server/src/commit/{m.Sha}/src/Api/Program.cs#L12", code!.Permalink);

        // The secret triage row: an absolute path made relative by the Forgejo runner root.
        var triage = await scope.ServiceProvider.GetRequiredService<FindingTriageService>().LoadAsync(m.ProjectId, m.Sha, "secrets");
        var secret = triage.Active.Single(r => r.FilePath!.EndsWith("appsettings.json"));
        Assert.Equal($"{m.Base}/pocketparlour/server/src/commit/{m.Sha}/appsettings.json#L4", secret.Permalink);

        // The history view's compare link.
        var history = await scope.ServiceProvider.GetRequiredService<FindingHistoryQuery>().LoadAsync(m.ProjectId, "sastSevere");
        Assert.Equal($"{m.Base}/pocketparlour/server/compare/aaa...bbb", history.Source!.Compare("aaa", "bbb"));
    }

    [SkippableFact]
    public async Task A_disabled_host_is_off_the_allowlist_so_nothing_links_to_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var m = await MapToForgejoAsync();
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var host = await db.SourceHosts.SingleAsync(h => h.Id == m.HostId);
        host.Enabled = false;
        await db.SaveChangesAsync();

        var sast = await db.Findings.AsNoTracking().SingleAsync(f => f.Hash.StartsWith("sast-") && f.ComponentVersion!.ProjectId == m.ProjectId);
        var code = await scope.ServiceProvider.GetRequiredService<FindingCodeQuery>().LoadAsync(m.ProjectId, sast.Id);
        Assert.Null(code!.Permalink);
        Assert.Null((await scope.ServiceProvider.GetRequiredService<FindingHistoryQuery>().LoadAsync(m.ProjectId, "sastSevere")).Source);

        // The mapping is kept — the settings screen says the host is disabled — and a NEW mapping to it is refused.
        var settings = scope.ServiceProvider.GetRequiredService<ProjectSettingsService>();
        Assert.False((await settings.RepositoryAsync(m.ProjectId))!.HostEnabled);
        var actors = await AppCovSeed.UsersAsync(db);
        var (client, other) = await AppCovSeed.ClientProjectAsync(db, "sh-disabled");
        var refused = await settings.SaveRepositoryAsync(actors.Admin, ScopeTarget.Project(client.Id, other.Id), other.Id, m.Base + "/a/b");
        Assert.Contains("disabled", refused.Error);
    }

    [SkippableFact]
    public async Task A_pasted_url_resolves_by_the_longest_matching_web_address()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();
        var root = $"https://code-{s}.example";
        var forgejo = (await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft($"root {s}", SourceHostKind.Forgejo, root))).Value;
        var gitlab = (await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft($"gl {s}", SourceHostKind.GitLab, root + "/gitlab"))).Value;

        var (host, path, error) = await ProjectSource.ResolveAsync(db, root + "/gitlab/group/sub/project/-/tree/main");
        Assert.Null(error);
        Assert.Equal((gitlab, "group/sub/project"), (host!.Id, path));

        (host, path, _) = await ProjectSource.ResolveAsync(db, root + "/owner/repo");
        Assert.Equal((forgejo, "owner/repo"), (host!.Id, path));

        (_, _, error) = await ProjectSource.ResolveAsync(db, root + "/owner-only");
        Assert.Contains("does not name a repository", error);
    }

    // ---- the CI run link's http allowance ---------------------------------------------------

    [SkippableFact]
    public async Task A_build_run_may_link_its_ci_run_over_http_only_to_a_registered_host()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = S();
        Guid projectId; string clientName, projectName, token;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var actors = await AppCovSeed.UsersAsync(db);
            Assert.True((await scope.ServiceProvider.GetRequiredService<SourceHostService>()
                .SaveAsync(actors.Admin, null, Forgejo(s))).Success);
            var (client, project) = await AppCovSeed.ClientProjectAsync(db, "sh-ci");
            (projectId, clientName, projectName) = (project.Id, client.Name, project.Name);
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(projectId, "sh", actors.Admin.UserId, default)).Plaintext;
        }
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var body = string.Join('\n',
            """{"schemaVersion":"1.0","ts":"2026-12-10T10:00:00Z","type":"build.started","buildId":"b","runId":"r1","traceId":"t","spanId":"s1","workerId":"w","seq":1,"payload":{"requestedTargets":["Ci"]}}""",
            """{"schemaVersion":"1.0","ts":"2026-12-10T10:01:00Z","type":"build.finished","buildId":"b","runId":"r1","traceId":"t","spanId":"s2","workerId":"w","seq":2,"payload":{"status":"succeeded","durationMs":60000,"exitCode":0}}""");
        Task<HttpResponseMessage> Post(string ciRunUrl) => http.PostAsync(
            $"/ingest/build-run?client={Uri.EscapeDataString(clientName)}&project={Uri.EscapeDataString(projectName)}&version=1.0.0&commitSha=abc{s}&ciRunUrl={Uri.EscapeDataString(ciRunUrl)}",
            new StringContent(body, Encoding.UTF8, "application/x-ndjson"));

        var registered = $"http://git-{s}.home.local/pocketparlour/server/actions/runs/7";
        var ok = await Post(registered);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal(registered, (await ok.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("runs")[0].GetProperty("ciRunUrl").GetString());

        var refused = await Post($"http://git-{s}.elsewhere.local/pocketparlour/server/actions/runs/7");
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("ciRunUrl must use https, not http", await refused.Content.ReadAsStringAsync());
    }

    // ---- the HTTP surface --------------------------------------------------------------------

    [SkippableFact]
    public async Task The_registry_api_is_instance_admin_only_and_goes_through_the_audited_service()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = S();
        ApiBSupport.World w;
        using (var scope = _fx.Scope())
            w = await ApiBSupport.SeedWorldAsync(_fx.Db(scope), "sh" + s);
        var authed = _fx.Factory!.WithTestAuth();
        var admin = authed.As(w.AdminId);
        var lead = authed.As(w.LeadId);
        var request = new SourceHostRequest($"api forgejo {s}", SourceHostKind.Forgejo, $"http://api-{s}.local");

        Assert.Equal(HttpStatusCode.Forbidden, (await lead.GetAsync("/source-hosts")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await lead.PostAsJsonAsync("/source-hosts", request, ApiBSupport.Json)).StatusCode);

        var created = await admin.PostAsJsonAsync("/source-hosts", request, ApiBSupport.Json);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var row = (await created.Content.ReadFromJsonAsync<JsonElement>(ApiBSupport.Json));
        var id = row.GetProperty("id").GetGuid();
        Assert.Equal("Forgejo", row.GetProperty("kind").GetString());

        var list = await admin.GetFromJsonAsync<JsonElement>("/source-hosts", ApiBSupport.Json);
        Assert.Contains(list.EnumerateArray(), h => h.GetProperty("id").GetGuid() == id);
        Assert.Contains(list.EnumerateArray(), h => h.GetProperty("id").GetGuid() == SourceHost.GitHubComId);

        var updated = await admin.PutAsJsonAsync($"/source-hosts/{id}", request with { Enabled = false }, ApiBSupport.Json);
        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.False((await updated.Content.ReadFromJsonAsync<JsonElement>(ApiBSupport.Json)).GetProperty("enabled").GetBoolean());

        var bad = await admin.PostAsJsonAsync("/source-hosts", request with { Name = $"x {s}", WebBaseUrl = "nope" }, ApiBSupport.Json);
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.DeleteAsync($"/source-hosts/{SourceHost.GitHubComId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await lead.DeleteAsync($"/source-hosts/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/source-hosts/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"/source-hosts/{id}")).StatusCode);

        using (var scope = _fx.Scope())
        {
            var actions = await _fx.Db(scope).AuditEntries.AsNoTracking()
                .Where(a => a.SubjectId == id).Select(a => a.Action).ToListAsync();
            Assert.Equal(3, actions.Count);   // added, updated, removed
        }
    }
}
