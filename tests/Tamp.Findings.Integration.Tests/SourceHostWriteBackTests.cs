using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Api.Endpoints;
using Tamp.Findings.Application.SourceHosts;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

// TFND-308: what a source host carries for WRITING to it — its API address and, on the GitHub kinds,
// the GitHub App that moved here from InstanceSettings. The rules under test: an Enterprise Server's API
// defaults to {web}/api/v3/ and follows its web address until edited; github.com's is fixed; the App's
// key is encrypted under the provider-secret key ring and never comes back out, on a row, over HTTP or
// in the audit log; and checks cannot be switched on without credentials or on a kind with no publisher.
[Collection(DatabaseCollection.Name)]
public class SourceHostWriteBackTests
{
    private readonly DatabaseFixture _fx;
    public SourceHostWriteBackTests(DatabaseFixture fx) => _fx = fx;

    private static string S() => Guid.NewGuid().ToString("N")[..10];
    private static string NewPem() { using var rsa = RSA.Create(2048); return rsa.ExportPkcs8PrivateKeyPem(); }

    private static SourceHostDraft Ghe(string s, string? web = null) =>
        new($"Corp GitHub {s}", SourceHostKind.GitHubEnterprise, web ?? $"https://ghe-{s}.corp.test");

    [SkippableFact]
    public async Task An_enterprise_servers_api_defaults_to_api_v3_and_follows_its_web_address_until_edited()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();
        async Task<SourceHostRow> Row(Guid id) => (await hosts.ListAsync()).Single(h => h.Id == id);

        var id = (await hosts.SaveAsync(actors.Admin, null, Ghe(s, $"https://ghe-{s}.corp.test/"))).Value;
        Assert.Equal($"https://ghe-{s}.corp.test/api/v3/", (await Row(id)).ApiBaseUrl);

        // The web address moves and the untouched API address moves with it.
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Ghe(s, $"https://git-{s}.corp.test"))).Success);
        Assert.Equal($"https://git-{s}.corp.test/api/v3/", (await Row(id)).ApiBaseUrl);

        // Edited by hand: normalised with one trailing slash, and kept when the web address moves again.
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Ghe(s, $"https://git-{s}.corp.test") with { ApiBaseUrl = $" https://api-{s}.corp.test/v3// " })).Success);
        Assert.Equal($"https://api-{s}.corp.test/v3/", (await Row(id)).ApiBaseUrl);
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Ghe(s, $"https://ghe2-{s}.corp.test"))).Success);
        Assert.Equal($"https://api-{s}.corp.test/v3/", (await Row(id)).ApiBaseUrl);

        // Blank puts the default back.
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Ghe(s, $"https://ghe2-{s}.corp.test") with { ApiBaseUrl = "" })).Success);
        Assert.Equal($"https://ghe2-{s}.corp.test/api/v3/", (await Row(id)).ApiBaseUrl);

        var bad = await hosts.SaveAsync(actors.Admin, id, Ghe(s, $"https://ghe2-{s}.corp.test") with { ApiBaseUrl = "not a url" });
        Assert.Contains("API address", bad.Error);

        // TFND-309: a commit-status kind starts with its own default; a kind nothing writes to, with none.
        var forgejo = (await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft($"f {s}", SourceHostKind.Forgejo, $"http://f-{s}.local"))).Value;
        Assert.Equal($"http://f-{s}.local/api/v1/", (await Row(forgejo)).ApiBaseUrl);
        var generic = (await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft($"g {s}", SourceHostKind.Generic, $"http://g-{s}.local",
            FileTemplate: $"http://g-{s}.local/{{repo}}/{{path}}"))).Value;
        Assert.Null((await Row(generic)).ApiBaseUrl);
    }

    [SkippableFact]
    public async Task Github_com_api_address_is_fixed_and_seeded()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();

        // Startup repairs it if anything ever moved it.
        (await db.SourceHosts.SingleAsync(h => h.Id == SourceHost.GitHubComId)).ApiBaseUrl = "https://elsewhere.test/";
        await db.SaveChangesAsync();
        await SourceHostService.SeedAsync(db);
        Assert.Equal(SourceHostApi.GitHubComApiBase, (await hosts.ListAsync()).Single(h => h.Id == SourceHost.GitHubComId).ApiBaseUrl);

        var github = new SourceHostDraft("github.com", SourceHostKind.GitHub, "https://github.com");
        Assert.Contains("fixed at https://api.github.com/",
            (await hosts.SaveAsync(actors.Admin, SourceHost.GitHubComId, github with { ApiBaseUrl = "https://ghe.corp.test/api/v3/" })).Error);
        // Spelling it the same way is not a change.
        Assert.True((await hosts.SaveAsync(actors.Admin, SourceHost.GitHubComId, github with { ApiBaseUrl = "https://api.github.com" })).Success);
    }

    [SkippableFact]
    public async Task A_github_app_key_is_encrypted_write_only_and_its_rotation_audited()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var protector = scope.ServiceProvider.GetRequiredService<ProviderSecretProtector>();
        var s = S();
        var pem = NewPem();

        var id = (await hosts.SaveAsync(actors.Admin, null, Ghe(s) with
        {
            GitHubAppId = " 1234 ", GitHubAppPrivateKey = pem + "\n", StatusName = " corp-gate ", StatusEnabled = true,
        })).Value;

        var stored = await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id);
        Assert.Equal(("1234", "corp-gate", true), (stored.GitHubAppId, stored.StatusName, stored.StatusEnabled));
        Assert.DoesNotContain("PRIVATE KEY", stored.GitHubAppPrivateKeyProtected, StringComparison.Ordinal);
        // Under the same purpose the instance-wide key always used, so the migrated key still opens.
        Assert.Equal(pem.Trim(), protector.Unprotect(ProviderSecretProtector.GitHubAppPurpose, stored.GitHubAppPrivateKeyProtected!));

        var row = (await hosts.ListAsync()).Single(h => h.Id == id);
        Assert.True(row.HasGitHubAppKey);
        var rendered = JsonSerializer.Serialize(row);
        Assert.DoesNotContain("PRIVATE KEY", rendered, StringComparison.Ordinal);
        Assert.DoesNotContain(stored.GitHubAppPrivateKeyProtected!, rendered, StringComparison.Ordinal);

        // A blank key keeps the stored one; a new one rotates it.
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Ghe(s) with { StatusName = "renamed" })).Success);
        Assert.Equal(stored.GitHubAppPrivateKeyProtected, (await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id)).GitHubAppPrivateKeyProtected);
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Ghe(s) with { GitHubAppPrivateKey = NewPem() })).Success);

        var details = await db.AuditEntries.AsNoTracking()
            .Where(a => a.SubjectId == id).OrderBy(a => a.At).Select(a => a.Detail!).ToListAsync();
        Assert.Equal(3, details.Count);
        Assert.Contains("GitHub App 1234, key stored; checks ON as \"corp-gate\"", details[0]);
        Assert.EndsWith("GitHub App key set", details[0], StringComparison.Ordinal);
        Assert.Contains("checks ON as \"renamed\"", details[1]);
        Assert.EndsWith("GitHub App key rotated", details[2], StringComparison.Ordinal);
        Assert.All(details, d => Assert.DoesNotContain("PRIVATE KEY", d, StringComparison.Ordinal));
        Assert.All(details, d => Assert.DoesNotContain(stored.GitHubAppPrivateKeyProtected!, d, StringComparison.Ordinal));
    }

    [SkippableTheory]
    [InlineData("checks without an app", SourceHostKind.GitHubEnterprise, true, null, false, "App id and a private key")]
    [InlineData("checks without a key", SourceHostKind.GitHubEnterprise, true, "12", false, "App id and a private key")]
    [InlineData("status on forgejo without a token", SourceHostKind.Forgejo, true, null, false, "need a status token")]
    [InlineData("app on forgejo", SourceHostKind.Forgejo, null, "12", false, "GitHub App belongs")]
    [InlineData("key on gitlab", SourceHostKind.GitLab, null, null, true, "GitHub App belongs")]
    [InlineData("spaced id", SourceHostKind.GitHubEnterprise, null, "12 34", false, "spaces")]
    [InlineData("long id", SourceHostKind.GitHubEnterprise, null, "123456789012345678901234567890123", false, "32 characters")]
    public async Task Write_back_settings_that_cannot_work_are_refused(
        string name, SourceHostKind kind, bool? statusEnabled, string? appId, bool withKey, string error)
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();

        var result = await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft(
            $"{name} {s}", kind, $"https://h-{s}.corp.test",
            StatusEnabled: statusEnabled, GitHubAppId: appId, GitHubAppPrivateKey: withKey ? NewPem() : null));

        Assert.False(result.Success);
        Assert.Contains(error, result.Error, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_key_that_is_not_a_pem_and_an_overlong_check_name_are_refused()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();

        Assert.Contains(".pem", (await hosts.SaveAsync(actors.Admin, null, Ghe(s) with { GitHubAppPrivateKey = "Iv1.client-secret" })).Error);
        Assert.Contains("128 characters", (await hosts.SaveAsync(actors.Admin, null, Ghe(s) with { StatusName = new string('x', 129) })).Error);
    }

    [SkippableFact]
    public async Task A_host_that_stops_being_a_github_server_drops_its_app()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();

        var id = (await hosts.SaveAsync(actors.Admin, null, Ghe(s) with { GitHubAppId = "5", GitHubAppPrivateKey = NewPem(), StatusEnabled = true })).Value;
        var moved = await hosts.SaveAsync(actors.Admin, id, Ghe(s) with { Kind = SourceHostKind.Forgejo });
        Assert.True(moved.Success, moved.Error);

        var stored = await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id);
        // TFND-309: and, Forgejo being a commit-status kind now, its API address follows to Forgejo's default.
        Assert.Equal((SourceHostKind.Forgejo, (string?)null, (string?)null, false, $"https://ghe-{s}.corp.test/api/v1/"),
            (stored.Kind, stored.GitHubAppId, stored.GitHubAppPrivateKeyProtected, stored.StatusEnabled, stored.ApiBaseUrl));
    }

    [SkippableFact]
    public async Task The_registry_api_takes_an_app_key_and_never_returns_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = S();
        ApiBSupport.World w;
        using (var scope = _fx.Scope())
            w = await ApiBSupport.SeedWorldAsync(_fx.Db(scope), "wb" + s);
        var admin = _fx.Factory!.WithTestAuth().As(w.AdminId);
        var pem = NewPem();
        var request = new SourceHostRequest($"api ghe {s}", SourceHostKind.GitHubEnterprise, $"https://ghe-{s}.corp.test",
            GitHubAppId: "77", GitHubAppPrivateKey: pem, StatusEnabled: true, StatusName: "corp-gate");

        var created = await admin.PostAsJsonAsync("/source-hosts", request, ApiBSupport.Json);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await created.Content.ReadAsStringAsync();
        var row = JsonDocument.Parse(body).RootElement;
        var id = row.GetProperty("id").GetGuid();
        Assert.Equal($"https://ghe-{s}.corp.test/api/v3/", row.GetProperty("apiBaseUrl").GetString());
        Assert.True(row.GetProperty("hasGitHubAppKey").GetBoolean());
        Assert.True(row.GetProperty("statusEnabled").GetBoolean());

        string ciphertext;
        using (var scope = _fx.Scope())
            ciphertext = (await _fx.Db(scope).SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id)).GitHubAppPrivateKeyProtected!;

        var list = await admin.GetStringAsync("/source-hosts");
        var updated = await (await admin.PutAsJsonAsync($"/source-hosts/{id}", request with { GitHubAppPrivateKey = null, StatusEnabled = false }, ApiBSupport.Json))
            .Content.ReadAsStringAsync();
        foreach (var response in new[] { body, list, updated })
        {
            Assert.DoesNotContain("PRIVATE KEY", response, StringComparison.Ordinal);
            Assert.DoesNotContain(ciphertext, response, StringComparison.Ordinal);
            Assert.DoesNotContain("privateKey", response, StringComparison.OrdinalIgnoreCase);
        }
        Assert.False(JsonDocument.Parse(updated).RootElement.GetProperty("statusEnabled").GetBoolean());
        Assert.True(JsonDocument.Parse(updated).RootElement.GetProperty("hasGitHubAppKey").GetBoolean());
    }
}
