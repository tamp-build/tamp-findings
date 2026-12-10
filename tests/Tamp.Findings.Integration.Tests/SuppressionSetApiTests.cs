using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using Tamp.Findings.Mcp;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// The HTTP surface and the read-only MCP tool for suppression sets (TFND-314). The service's rules
/// are proven in SuppressionSetIntegrationTests; these prove the endpoints carry them through — the
/// acting user from the signed-in identity, a refusal as 403 and invalid input as 400 — and that the
/// visibility filter keeps another tenant's ids out.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class SuppressionSetApiTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private static object Body(string name, string glob = "**/celebration.ts") => new
    {
        name,
        justification = "Cosmetic randomness only; outcomes are dealt server-side.",
        ownerLogin = (string?)null,
        reviewBy = DateTimeOffset.UtcNow.AddDays(90),
        entries = new object[] { new { ruleIds = new[] { "typescript:S2245" }, pathGlob = glob, scanner = "SonarQube" } },
    };

    [SkippableFact]
    public async Task An_admin_authors_and_a_project_lead_attaches_and_detaches_over_http()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var admin = await ApiAHarness.UserAsync(_fx, admin: true);
        var lead = await ApiAHarness.UserAsync(_fx, admin: false);
        var tree = await ApiAHarness.ClientProjectAsync(_fx);
        var sibling = await ApiAHarness.ClientProjectAsync(_fx, tree.ClientId, tree.ClientName);
        await ApiAHarness.GrantAsync(_fx, lead, ProjectRole.LeadDev, tree.ClientId, tree.ProjectId);
        var asAdmin = ApiAHarness.Http(_fx, admin);
        var asLead = ApiAHarness.Http(_fx, lead);
        var name = "api-set-" + ApiAHarness.Sfx();

        // Authoring is the admin's; the lead is refused with 403, and a bad glob is a 400.
        Assert.Equal(HttpStatusCode.Forbidden, (await asLead.PostAsJsonAsync("/suppression-sets", Body(name))).StatusCode);
        var wide = await asAdmin.PostAsJsonAsync("/suppression-sets", Body(name, "**/*.ts"));
        Assert.Equal(HttpStatusCode.BadRequest, wide.StatusCode);
        Assert.Contains("rule-everywhere", await wide.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var created = await asAdmin.PostAsJsonAsync("/suppression-sets", Body(name));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var setId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        var list = await ApiAHarness.GetJsonAsync(asLead, "/suppression-sets");
        Assert.Contains(list.EnumerateArray(), s => s.GetProperty("name").GetString() == name);

        var put = await asAdmin.PutAsJsonAsync($"/suppression-sets/{setId}", Body(name, "renderer/**"));
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await asLead.PostAsJsonAsync($"/suppression-sets/{setId}/reconfirm",
            new { reviewBy = DateTimeOffset.UtcNow.AddDays(30) })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await asAdmin.PostAsJsonAsync($"/suppression-sets/{setId}/reconfirm",
            new { reviewBy = DateTimeOffset.UtcNow.AddDays(30), note = "still true" })).StatusCode);

        // Attaching: the lead's own project yes, the sibling and the client no.
        Assert.Equal(HttpStatusCode.Forbidden, (await asLead.PostAsJsonAsync($"/suppression-sets/{setId}/attachments",
            new { projectId = sibling.ProjectId, reason = "noise" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await asLead.PostAsJsonAsync($"/suppression-sets/{setId}/attachments",
            new { clientId = tree.ClientId, reason = "noise" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await asLead.PostAsJsonAsync($"/suppression-sets/{setId}/attachments",
            new { projectId = tree.ProjectId, reason = "" })).StatusCode);
        var attached = await asLead.PostAsJsonAsync($"/suppression-sets/{setId}/attachments",
            new { projectId = tree.ProjectId, reason = "cosmetic animation" });
        Assert.Equal(HttpStatusCode.Created, attached.StatusCode);
        var attachmentId = (await attached.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        var here = await ApiAHarness.GetJsonAsync(asLead, $"/suppression-sets/attached?projectId={tree.ProjectId}");
        Assert.Equal(setId, Assert.Single(here.EnumerateArray()).GetProperty("setId").GetGuid());
        var detail = await ApiAHarness.GetJsonAsync(asAdmin, $"/suppression-sets/{setId}");
        Assert.Equal(1, detail.GetProperty("attachments").GetArrayLength());

        Assert.Equal(HttpStatusCode.NoContent, (await asLead.DeleteAsync($"/suppression-sets/attachments/{attachmentId}?reason=fixed")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await asLead.DeleteAsync($"/suppression-sets/attachments/{Guid.NewGuid()}")).StatusCode);
        Assert.Empty((await ApiAHarness.GetJsonAsync(asLead, $"/suppression-sets/attached?projectId={tree.ProjectId}")).EnumerateArray());

        Assert.Equal(HttpStatusCode.NotFound, (await asAdmin.GetAsync($"/suppression-sets/{Guid.NewGuid()}")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await asAdmin.GetAsync("/suppression-sets/attached")).StatusCode);
    }

    [SkippableFact]
    public async Task Another_tenants_attachments_are_neither_listed_nor_counted_as_visible()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var admin = await ApiAHarness.UserAsync(_fx, admin: true);
        var outsider = await ApiAHarness.UserAsync(_fx, admin: false);
        var mine = await ApiAHarness.ClientProjectAsync(_fx);
        var theirs = await ApiAHarness.ClientProjectAsync(_fx);
        await ApiAHarness.GrantAsync(_fx, outsider, ProjectRole.LeadDev, mine.ClientId, mine.ProjectId);
        var asAdmin = ApiAHarness.Http(_fx, admin);
        var asOutsider = ApiAHarness.Http(_fx, outsider);

        var setId = (await (await asAdmin.PostAsJsonAsync("/suppression-sets", Body("api-tenancy-" + ApiAHarness.Sfx())))
            .Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.Created, (await asAdmin.PostAsJsonAsync($"/suppression-sets/{setId}/attachments",
            new { clientId = theirs.ClientId, reason = "their noise" })).StatusCode);

        var detail = await ApiAHarness.GetJsonAsync(asOutsider, $"/suppression-sets/{setId}");
        Assert.Equal(0, detail.GetProperty("attachments").GetArrayLength());
        Assert.Equal(1, detail.GetProperty("hiddenAttachments").GetInt32());

        // Another tenant's ids are refused by the visibility filter, not answered.
        Assert.Equal(HttpStatusCode.NotFound, (await asOutsider.GetAsync($"/suppression-sets/attached?clientId={theirs.ClientId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await asOutsider.GetAsync($"/suppression-sets/attached?projectId={theirs.ProjectId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await ApiAHarness.Http(_fx, null).GetAsync("/suppression-sets")).StatusCode);
    }

    // ---- MCP: get_suppression_sets ------------------------------------------------------------

    private static JsonElement Json(object o) =>
        JsonSerializer.SerializeToElement(o, new JsonSerializerOptions(JsonSerializerDefaults.Web));

    [SkippableFact]
    public async Task get_suppression_sets_lists_what_reaches_the_project_and_nothing_of_another_tenants()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var admin = await ApiAHarness.UserAsync(_fx, admin: true);
        var mine = await ApiAHarness.ClientProjectAsync(_fx);
        var sibling = await ApiAHarness.ClientProjectAsync(_fx, mine.ClientId, mine.ClientName);
        var theirs = await ApiAHarness.ClientProjectAsync(_fx);
        var asAdmin = ApiAHarness.Http(_fx, admin);

        async Task<Guid> Create(string name) =>
            (await (await asAdmin.PostAsJsonAsync("/suppression-sets", Body(name)))
                .Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        var s = ApiAHarness.Sfx();
        var clientWide = await Create($"mcp-a-{s}");
        var projectOnly = await Create($"mcp-b-{s}");
        var foreign = await Create($"mcp-c-{s}");
        await asAdmin.PostAsJsonAsync($"/suppression-sets/{clientWide}/attachments", new { clientId = mine.ClientId, reason = "every repo" });
        await asAdmin.PostAsJsonAsync($"/suppression-sets/{projectOnly}/attachments", new { projectId = sibling.ProjectId, reason = "sibling only" });
        await asAdmin.PostAsJsonAsync($"/suppression-sets/{foreign}/attachments", new { clientId = theirs.ClientId, reason = "theirs" });

        using var scope = _fx.Scope();
        var reads = scope.ServiceProvider.GetRequiredService<AgentReadService>();
        var ctx = new AgentContext();
        ctx.Attach(new AgentIdentity(Guid.NewGuid(), "agent", Principal.For(Guid.Empty, "agent:test", false, []),
            ScopeTarget.Project(mine.ClientId, mine.ProjectId)));

        var result = Json(await FindingsTools.GetSuppressionSetsAsync(reads, ctx, mine.ProjectId));
        var set = Assert.Single(result.GetProperty("sets").EnumerateArray());
        Assert.Equal($"mcp-a-{s}", set.GetProperty("name").GetString());
        Assert.False(set.GetProperty("lapsed").GetBoolean());
        Assert.Equal("**/celebration.ts", set.GetProperty("entries")[0].GetProperty("pathGlob").GetString());
        Assert.Equal("client", set.GetProperty("attachedVia")[0].GetProperty("tier").GetString());
        Assert.Equal(JsonValueKind.Null, result.GetProperty("note").ValueKind);

        var outside = Json(await FindingsTools.GetSuppressionSetsAsync(reads, ctx, theirs.ProjectId));
        Assert.Contains("outside this token's scope", outside.GetProperty("error").GetString(), StringComparison.Ordinal);

        // A project with nothing attached says so.
        var other = await ApiAHarness.ClientProjectAsync(_fx);
        var none = new AgentContext();
        none.Attach(new AgentIdentity(Guid.NewGuid(), "agent", Principal.For(Guid.Empty, "agent:test", false, []),
            ScopeTarget.Project(other.ClientId, other.ProjectId)));
        var nothing = Json(await FindingsTools.GetSuppressionSetsAsync(reads, none, other.ProjectId));
        Assert.Equal(0, nothing.GetProperty("sets").GetArrayLength());
        Assert.Contains("No suppression set", nothing.GetProperty("note").GetString(), StringComparison.Ordinal);
    }
}
