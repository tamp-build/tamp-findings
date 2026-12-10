using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Suppressions;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using Tamp.Findings.Web.Components.Admin;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// Drives System > Suppression sets and the attach/detach card on client and project settings
/// (TFND-314). The PageB world is shared, so every set here names rule ids no finding carries:
/// attaching one re-evaluates nothing, and the shared projects' counts hold still for other tests.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBSuppressionSetsTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private static int RowIndex(PageBRenderHost page, string name)
    {
        var rows = page.Elements.Where(e => e.Name == "tr").Select(e => e.Text).ToList();
        var i = rows.FindIndex(t => t.Contains(name, StringComparison.Ordinal));
        Assert.True(i >= 0, $"no row for {name}: " + string.Join(" | ", rows));
        return i;
    }

    private static string Field(PageBRenderHost page, string tag, string label) =>
        page.Elements.Single(e => e.Name == tag && e.Label.Contains(label, StringComparison.Ordinal)).Attr("value");

    private static async Task<Guid> InertSetAsync(PageBWorld w, string name)
    {
        using var scope = w.Host.Services.CreateScope();
        var r = await scope.ServiceProvider.GetRequiredService<SuppressionSetService>().SaveAsync(PageBWorld.AdminId, null,
            new SuppressionSetDraft(name, "Nothing carries this rule; a UI fixture.", null, null,
                [new SuppressionSetEntryDraft([$"pageb-inert:{name.Replace(' ', '-')}"], "fixtures/**", null)]));
        Assert.True(r.Success, r.Error);
        return r.Value;
    }

    [SkippableFact]
    public async Task An_admin_creates_views_edits_and_reconfirms_a_set()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<SuppressionSetsPanel>(w, new Dictionary<string, object?>());
        Assert.Contains("there are no rule-everywhere entries", page.Text);

        // Refused blank, refused a line that is not "rules | glob", refused a glob that names nothing.
        Assert.True(await page.ClickAsync("New set"));
        Assert.Contains("New suppression set", page.Text);
        Assert.True(await page.ClickAsync("Save set"));
        Assert.Contains("needs a name", page.Text);

        var s = Guid.NewGuid().ToString("N")[..8];
        var name = $"PageB noise {s}";
        Assert.True(await page.TypeLabelAsync("Name", name));
        Assert.True(await page.TypeLabelAsync("Justification", "Fixture strings, never shipped."));
        Assert.True(await page.TypeLabelAsync("Entries", $"pageb-rule-{s}"));
        Assert.True(await page.ClickAsync("Save set"));
        Assert.Contains("Line 1 should read", page.Text);
        Assert.True(await page.TypeLabelAsync("Entries", $"pageb-rule-{s} | src/x.ts | NotAScanner"));
        Assert.True(await page.ClickAsync("Save set"));
        Assert.Contains("is not a scanner", page.Text);
        Assert.True(await page.TypeLabelAsync("Entries", $"pageb-rule-{s} | **/*.ts"));
        Assert.True(await page.ClickAsync("Save set"));
        Assert.Contains("rule-everywhere", page.Text);
        Assert.True(await page.TypeLabelAsync("Review by", "not-a-date"));
        Assert.True(await page.TypeLabelAsync("Entries", $"pageb-rule-{s}, pageb-other-{s} | fixtures/legacy/** | SonarQube\n\npageb-rule-{s} | **/golden.json"));
        Assert.True(await page.ClickAsync("Save set"));
        Assert.Contains("not a date", page.Text);
        Assert.True(await page.TypeLabelAsync("Review by", "2099-01-31"));
        Assert.True(await page.ClickAsync("Save set"));
        Assert.DoesNotContain("New suppression set", page.Text);
        var row = page.Elements.Where(e => e.Name == "tr").Single(r => r.Text.Contains(name, StringComparison.Ordinal)).Text;
        Assert.Contains("2099-01-31", row);
        Assert.Contains("NOT ATTACHED", row);

        // View it: entries, and no attachments.
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "view", RowIndex(page, name)));
        Assert.Contains("fixtures/legacy/**", page.Text);
        Assert.Contains($"pageb-rule-{s}, pageb-other-{s}", page.Text);
        Assert.Contains("Attached nowhere you can see", page.Text);

        // Edit: the dialog comes back filled in, one line per entry.
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "edit", RowIndex(page, name)));
        Assert.Contains("Edit suppression set", page.Text);
        Assert.Equal(name, Field(page, "input", "Name"));
        Assert.Equal("2099-01-31", Field(page, "input", "Review by"));
        var entries = Field(page, "textarea", "Entries");
        Assert.Contains($"pageb-rule-{s}, pageb-other-{s} | fixtures/legacy/** | SonarQube", entries);
        Assert.Contains($"pageb-rule-{s} | **/golden.json", entries);
        Assert.True(await page.TypeLabelAsync("Justification", "Fixture strings, never shipped; checked again."));
        Assert.True(await page.ClickAsync("Save set"));
        Assert.DoesNotContain("Edit suppression set", page.Text);
        Assert.Contains("checked again", page.Text);   // the open detail view reloaded

        // Re-confirm: a date is required, then the next review shows.
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "re-confirm", RowIndex(page, name)));
        Assert.Contains("Re-confirm suppression set", page.Text);
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "Re-confirm"));
        Assert.Contains("Pick the next review date", page.Text);
        Assert.True(await page.TypeLabelAsync("Next review", "2099-06-30"));
        Assert.True(await page.TypeLabelAsync("Note", "still fixtures"));
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "Re-confirm"));
        Assert.DoesNotContain("Re-confirm suppression set", page.Text);
        Assert.Contains("2099-06-30", page.Elements.Where(e => e.Name == "tr").Single(r => r.Text.Contains(name, StringComparison.Ordinal)).Text);
        Assert.Contains("last re-confirmed", page.Text);
        Assert.Empty(page.Errors);
    }

    [SkippableFact]
    public async Task Anyone_else_reads_the_library_but_cannot_author()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var name = "PageB read-only " + Guid.NewGuid().ToString("N")[..8];
        await InertSetAsync(w, name);

        await using var page = await PageBRenderHost.RenderAsync<SuppressionSetsPanel>(w, new Dictionary<string, object?>(), PageBWorld.Iso);
        Assert.Contains(name, page.Text);
        Assert.False(await page.ClickAsync("New set"));
        Assert.False(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "edit"));
        Assert.False(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "re-confirm"));
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "view", RowIndex(page, name)));
        Assert.Contains("fixtures/**", page.Text);
        Assert.Empty(page.Errors);
    }

    [SkippableFact]
    public async Task A_lead_attaches_a_set_to_a_project_and_detaches_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var name = "PageB attach " + Guid.NewGuid().ToString("N")[..8];
        var setId = await InertSetAsync(w, name);
        var (_, projectId) = await w.NewProjectAsync("pageb-sets-");

        await using var page = await PageBRenderHost.RenderAsync<SuppressionSetAttachments>(w,
            new Dictionary<string, object?> { ["ClientId"] = w.ClientId, ["ProjectId"] = projectId }, PageBWorld.Lead);
        Assert.Contains("No suppression set is attached here.", page.Text);

        Assert.True(await page.ClickAsync("Attach a set"));
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "Attach"));
        Assert.Contains("Choose a set.", page.Text);
        Assert.True(await page.TypeLabelAsync("Set", setId.ToString()));
        Assert.Contains("a UI fixture", page.Text);                 // the chosen set's justification
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "Attach"));
        Assert.Contains("reason is required", page.Text);
        Assert.True(await page.TypeLabelAsync("Reason", "fixture noise in this repo"));
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "Attach"));
        Assert.DoesNotContain("Attach a suppression set", page.Text);
        var row = page.Elements.Where(e => e.Name == "tr").Single(r => r.Text.Contains(name, StringComparison.Ordinal)).Text;
        Assert.Contains("fixture noise in this repo", row);

        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "detach"));
        Assert.Contains("No suppression set is attached here.", page.Text);
        Assert.Empty(page.Errors);
    }

    [SkippableFact]
    public async Task A_client_attachment_shows_on_its_projects_and_only_client_authority_may_lift_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var name = "PageB client " + Guid.NewGuid().ToString("N")[..8];
        var setId = await InertSetAsync(w, name);

        // A client of its own, so a client-wide attachment touches nothing the other PageB tests read.
        var client = new Client { Name = "pageb-sets-client-" + Guid.NewGuid().ToString("N")[..8] };
        var project = new Project { ClientId = client.Id, Name = "pageb-sets-proj-" + Guid.NewGuid().ToString("N")[..8] };
        using (var scope = w.Host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
            db.Clients.Add(client);
            db.Projects.Add(project);
            db.ProjectRoleAssignments.Add(new ProjectRoleAssignment
            {
                UserId = PageBWorld.ViewerId, Role = ProjectRole.LeadDev, ClientId = client.Id, ProjectId = project.Id,
            });
            await db.SaveChangesAsync();
        }

        await using (var page = await PageBRenderHost.RenderAsync<SuppressionSetAttachments>(w,
                         new Dictionary<string, object?> { ["ClientId"] = client.Id }))
        {
            Assert.Contains("in every project of this client", page.Text);
            Assert.True(await page.ClickAsync("Attach a set"));
            Assert.True(await page.TypeLabelAsync("Set", setId.ToString()));
            Assert.True(await page.TypeLabelAsync("Reason", "every repo carries the fixtures"));
            Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "Attach"));
            Assert.Contains("every project", page.Elements.Where(e => e.Name == "tr").Single(r => r.Text.Contains(name, StringComparison.Ordinal)).Text);
        }

        // On the project, as its Lead Dev: listed as coming from the client, and not theirs to detach.
        await using (var page = await PageBRenderHost.RenderAsync<SuppressionSetAttachments>(w,
                         new Dictionary<string, object?> { ["ClientId"] = client.Id, ["ProjectId"] = project.Id }, PageBWorld.Viewer))
        {
            var row = page.Elements.Where(e => e.Name == "tr").Single(r => r.Text.Contains(name, StringComparison.Ordinal)).Text;
            Assert.Contains("via the client", row);
            Assert.False(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "detach"));
            Assert.Empty(page.Errors);
        }

        // The admin can, from the project.
        await using (var page = await PageBRenderHost.RenderAsync<SuppressionSetAttachments>(w,
                         new Dictionary<string, object?> { ["ClientId"] = client.Id, ["ProjectId"] = project.Id }))
        {
            Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "detach"));
            Assert.Contains("No suppression set is attached here.", page.Text);
            Assert.Empty(page.Errors);
        }
    }

    [SkippableFact]
    public async Task A_viewer_sees_the_card_but_cannot_attach()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<SuppressionSetAttachments>(w,
            new Dictionary<string, object?> { ["ClientId"] = w.ClientId, ["ProjectId"] = w.EmptyProjectId }, PageBWorld.Viewer);
        Assert.Contains("Suppression sets", page.Text);
        Assert.False(await page.ClickAsync("Attach a set"));
        Assert.Empty(page.Errors);
    }
}
