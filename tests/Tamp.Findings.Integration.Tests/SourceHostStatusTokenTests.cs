using System.Net;
using System.Net.Http.Json;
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

// TFND-309: the commit-status token a Forgejo/Gitea, GitLab, Azure DevOps or Bitbucket Data Center host
// holds. The rules under test, the same ones TFND-308 holds the GitHub App key to: encrypted under the
// provider-secret key ring (its own purpose), write-only on a row, over HTTP and in the audit log; every
// set, rotation and removal audited as Access; only the four status kinds may hold one; and publishing
// cannot be switched on without one.
[Collection(DatabaseCollection.Name)]
public class SourceHostStatusTokenTests
{
    private readonly DatabaseFixture _fx;
    public SourceHostStatusTokenTests(DatabaseFixture fx) => _fx = fx;

    private static string S() => Guid.NewGuid().ToString("N")[..10];

    private static SourceHostDraft Forgejo(string s) => new($"Lab Forgejo {s}", SourceHostKind.Forgejo, $"http://forgejo-{s}.local");

    [SkippableFact]
    public async Task A_status_token_is_encrypted_write_only_and_every_change_audited()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var protector = scope.ServiceProvider.GetRequiredService<ProviderSecretProtector>();
        var s = S();
        const string token = "0123456789abcdef0123456789abcdef01234567";

        var id = (await hosts.SaveAsync(actors.Admin, null, Forgejo(s) with { StatusToken = $"  {token}\n", StatusEnabled = true })).Value;

        var stored = await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id);
        Assert.True(stored.StatusEnabled);
        Assert.Equal($"http://forgejo-{s}.local/api/v1/", stored.ApiBaseUrl);
        Assert.DoesNotContain(token, stored.StatusCredentialProtected, StringComparison.Ordinal);
        Assert.Equal(token, protector.Unprotect(ProviderSecretProtector.StatusTokenPurpose, stored.StatusCredentialProtected!));

        var row = (await hosts.ListAsync()).Single(h => h.Id == id);
        Assert.True(row.HasStatusToken);
        Assert.False(row.HasGitHubAppKey);
        var rendered = JsonSerializer.Serialize(row);
        Assert.DoesNotContain(token, rendered, StringComparison.Ordinal);
        Assert.DoesNotContain(stored.StatusCredentialProtected!, rendered, StringComparison.Ordinal);

        // Blank keeps it; a new one rotates it; removing it needs publishing off.
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Forgejo(s) with { StatusName = "lab-gate" })).Success);
        Assert.Equal(stored.StatusCredentialProtected, (await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id)).StatusCredentialProtected);
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Forgejo(s) with { StatusToken = "fedcba9876543210" })).Success);
        Assert.Contains("need a status token",
            (await hosts.SaveAsync(actors.Admin, id, Forgejo(s) with { ClearStatusToken = true })).Error);
        Assert.True((await hosts.SaveAsync(actors.Admin, id, Forgejo(s) with { ClearStatusToken = true, StatusEnabled = false })).Success);

        var after = await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id);
        Assert.Null(after.StatusCredentialProtected);
        Assert.False(after.StatusEnabled);
        Assert.False((await hosts.ListAsync()).Single(h => h.Id == id).HasStatusToken);

        var audits = await db.AuditEntries.AsNoTracking()
            .Where(a => a.SubjectId == id).OrderBy(a => a.At).ToListAsync();
        Assert.Equal(4, audits.Count);
        Assert.All(audits, a => Assert.Equal(AuditClass.Access, a.Class));
        var details = audits.Select(a => a.Detail!).ToList();
        Assert.Contains("status token stored; checks ON as \"tamp.findings\"", details[0]);
        Assert.EndsWith("status token set", details[0], StringComparison.Ordinal);
        Assert.Contains("checks ON as \"lab-gate\"", details[1]);
        Assert.EndsWith("status token rotated", details[2], StringComparison.Ordinal);
        Assert.EndsWith("status token removed", details[3], StringComparison.Ordinal);
        Assert.All(details, d => Assert.DoesNotContain(token, d, StringComparison.Ordinal));
        Assert.All(details, d => Assert.DoesNotContain("fedcba9876543210", d, StringComparison.Ordinal));
        Assert.All(details, d => Assert.DoesNotContain(stored.StatusCredentialProtected!, d, StringComparison.Ordinal));
    }

    [SkippableTheory]
    [InlineData(SourceHostKind.Forgejo, "/api/v1/")]
    [InlineData(SourceHostKind.GitLab, "/api/v4/")]
    [InlineData(SourceHostKind.AzureDevOps, "/")]
    [InlineData(SourceHostKind.BitbucketDataCenter, "/rest/")]
    public async Task Each_status_kind_can_be_switched_on_with_a_token(SourceHostKind kind, string apiSuffix)
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();
        var web = $"https://{kind.ToString().ToLowerInvariant()}-{s}.corp.test";

        var refused = await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft($"{kind} {s}", kind, web, StatusEnabled: true));
        Assert.Contains("need a status token", refused.Error);

        var saved = await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft($"{kind} {s}", kind, web, StatusEnabled: true, StatusToken: "tok"));
        Assert.True(saved.Success, saved.Error);
        var row = (await hosts.ListAsync()).Single(h => h.Id == saved.Value);
        Assert.Equal((true, true, web + apiSuffix), (row.StatusEnabled, row.HasStatusToken, row.ApiBaseUrl));
    }

    [SkippableTheory]
    [InlineData("token on github enterprise", SourceHostKind.GitHubEnterprise, "tok", false, "GitHub App, not a status token")]
    [InlineData("token on generic", SourceHostKind.Generic, "tok", false, "belongs to a Forgejo, GitLab")]
    [InlineData("token and remove", SourceHostKind.GitLab, "tok", true, "not both")]
    [InlineData("spaced token", SourceHostKind.GitLab, "glpat abc", false, "must not contain spaces")]
    [InlineData("pasted file", SourceHostKind.BitbucketDataCenter, "LONG", false, "longer than 512")]
    public async Task Token_settings_that_cannot_work_are_refused(
        string name, SourceHostKind kind, string token, bool clear, string error)
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();
        var web = $"https://h-{s}.corp.test";

        var result = await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft(
            $"{name} {s}", kind, web,
            FileTemplate: kind == SourceHostKind.Generic ? web + "/{repo}/{path}" : null,
            StatusToken: token == "LONG" ? new string('x', SourceHostService.MaxStatusToken + 1) : token,
            ClearStatusToken: clear));

        Assert.False(result.Success);
        Assert.Contains(error, result.Error, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_generic_host_takes_no_status_write_back()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var actors = await AppCovSeed.UsersAsync(_fx.Db(scope));
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();
        var web = $"https://cgit-{s}.corp.test";

        var result = await hosts.SaveAsync(actors.Admin, null, new SourceHostDraft(
            $"cgit {s}", SourceHostKind.Generic, web, FileTemplate: web + "/{repo}/{path}", StatusEnabled: true));
        Assert.Contains("takes no status write-back", result.Error);
    }

    // A token is the credential of the server software that issued it: a host whose kind changes drops it,
    // and publishing goes off with it.
    [SkippableFact]
    public async Task A_host_that_changes_kind_drops_its_token_and_stops_publishing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();

        var id = (await hosts.SaveAsync(actors.Admin, null, Forgejo(s) with { StatusToken = "tok", StatusEnabled = true })).Value;
        var moved = await hosts.SaveAsync(actors.Admin, id, Forgejo(s) with { Kind = SourceHostKind.GitLab });
        Assert.True(moved.Success, moved.Error);

        var stored = await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id);
        Assert.Equal((SourceHostKind.GitLab, (string?)null, false, $"http://forgejo-{s}.local/api/v4/"),
            (stored.Kind, stored.StatusCredentialProtected, stored.StatusEnabled, stored.ApiBaseUrl));

        // Onto a GitHub server: no token either, and no App appears from nowhere.
        var id2 = (await hosts.SaveAsync(actors.Admin, null, Forgejo(S()) with { StatusToken = "tok" })).Value;
        var row2 = await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id2);
        Assert.True((await hosts.SaveAsync(actors.Admin, id2, new SourceHostDraft(row2.Name, SourceHostKind.GitHubEnterprise, "https://" + row2.WebBaseUrl[7..]))).Success);
        Assert.Null((await db.SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id2)).StatusCredentialProtected);
    }

    // A Forgejo row registered before TFND-309 has no API address (TFND-308 had no publisher for it). An
    // edit that does not touch the field gives it the default instead of keeping the null as if hand-set.
    [SkippableFact]
    public async Task A_status_host_without_an_api_address_takes_the_default_on_its_next_save()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var actors = await AppCovSeed.UsersAsync(db);
        var hosts = scope.ServiceProvider.GetRequiredService<SourceHostService>();
        var s = S();

        var id = (await hosts.SaveAsync(actors.Admin, null, Forgejo(s))).Value;
        (await db.SourceHosts.SingleAsync(h => h.Id == id)).ApiBaseUrl = null;
        await db.SaveChangesAsync();

        Assert.True((await hosts.SaveAsync(actors.Admin, id, Forgejo(s))).Success);
        Assert.Equal($"http://forgejo-{s}.local/api/v1/", (await hosts.ListAsync()).Single(h => h.Id == id).ApiBaseUrl);
    }

    [SkippableFact]
    public async Task The_registry_api_takes_a_status_token_and_never_returns_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = S();
        ApiBSupport.World w;
        using (var scope = _fx.Scope())
            w = await ApiBSupport.SeedWorldAsync(_fx.Db(scope), "st" + s);
        var admin = _fx.Factory!.WithTestAuth().As(w.AdminId);
        const string token = "glpat-AbCdEf0123456789";
        var request = new SourceHostRequest($"api gitlab {s}", SourceHostKind.GitLab, $"https://gitlab-{s}.corp.test",
            StatusToken: token, StatusEnabled: true, StatusName: "corp-gate");

        var created = await admin.PostAsJsonAsync("/source-hosts", request, ApiBSupport.Json);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await created.Content.ReadAsStringAsync();
        var row = JsonDocument.Parse(body).RootElement;
        var id = row.GetProperty("id").GetGuid();
        Assert.Equal($"https://gitlab-{s}.corp.test/api/v4/", row.GetProperty("apiBaseUrl").GetString());
        Assert.True(row.GetProperty("hasStatusToken").GetBoolean());
        Assert.True(row.GetProperty("statusEnabled").GetBoolean());

        string ciphertext;
        using (var scope = _fx.Scope())
            ciphertext = (await _fx.Db(scope).SourceHosts.AsNoTracking().SingleAsync(h => h.Id == id)).StatusCredentialProtected!;

        var list = await admin.GetStringAsync("/source-hosts");
        var updated = await (await admin.PutAsJsonAsync($"/source-hosts/{id}", request with { StatusToken = null, StatusEnabled = false }, ApiBSupport.Json))
            .Content.ReadAsStringAsync();
        foreach (var response in new[] { body, list, updated })
        {
            Assert.DoesNotContain(token, response, StringComparison.Ordinal);
            Assert.DoesNotContain(ciphertext, response, StringComparison.Ordinal);
            Assert.DoesNotContain("statusCredential", response, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("\"statusToken\"", response, StringComparison.OrdinalIgnoreCase);
        }
        Assert.False(JsonDocument.Parse(updated).RootElement.GetProperty("statusEnabled").GetBoolean());
        Assert.True(JsonDocument.Parse(updated).RootElement.GetProperty("hasStatusToken").GetBoolean());
    }
}
