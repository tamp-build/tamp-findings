using Tamp.Findings.Web.Components.Admin;

namespace Tamp.Findings.Integration.Tests;

/// <summary>Drives System > Source hosts (TFND-307): add, validate, edit, disable, delete, and the read-only view.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class PageBSourceHostsPanelTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    // The table lists every host on the instance, so find this test's row by position: the nth
    // "edit"/"delete" button belongs to the nth row. The collection runs serially, so the list holds still.
    private static int RowIndex(PageBRenderHost page, string name)
    {
        var cells = page.Elements.Where(e => e.Name == "td").Select(e => e.Text).ToList();
        var names = page.Elements.Where(e => e.Name == "tr").Select(e => e.Text).ToList();
        Assert.Contains(name, cells);
        // The static <thead> renders as markup, so every <tr> element is a host row.
        var i = names.FindIndex(t => t.Contains(name, StringComparison.Ordinal));
        Assert.True(i >= 0, $"no row for {name}: " + string.Join(" | ", names));
        return i;
    }

    private static string Roots(PageBRenderHost page) =>
        page.Elements.Single(e => e.Name == "textarea" && e.Label.Contains("Runner roots", StringComparison.Ordinal)).Attr("value");

    [SkippableFact]
    public async Task An_admin_adds_a_generic_host_edits_disables_and_deletes_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<SourceHostsPanel>(w, new Dictionary<string, object?>());
        Assert.Contains("https://github.com", page.Text);
        Assert.Contains("BUILT IN", page.Text);

        // Add: refused blank, refused off-host template, then saved.
        Assert.True(await page.ClickAsync("Add a host"));
        Assert.Contains("Add source host", page.Text);
        Assert.Equal("/workspace/*/*/", Roots(page));                  // Forgejo's default roots
        Assert.True(await page.ClickAsync("Save host"));
        Assert.Contains("needs a name", page.Text);

        var s = Guid.NewGuid().ToString("N")[..8];
        var name = $"cgit {s}";
        var webBase = $"https://cgit-{s}.example";
        Assert.True(await page.ClickAsync("Generic (templates)"));
        Assert.Equal("", Roots(page));                                 // roots followed the kind
        Assert.True(await page.TypeLabelAsync("Name", name));
        Assert.True(await page.TypeLabelAsync("Web address", webBase));
        Assert.True(await page.TypeLabelAsync("File template", "https://elsewhere.example/{repo}/{path}"));
        Assert.True(await page.ClickAsync("Save host"));
        Assert.Contains("this host", page.Text);
        Assert.True(await page.TypeLabelAsync("File template", webBase + "/{repo}/tree/{path}?id={sha}"));
        Assert.True(await page.TypeLabelAsync("Commit template", webBase + "/{repo}/commit/?id={sha}"));
        Assert.True(await page.ClickAsync("Save host"));
        Assert.DoesNotContain("Add source host", page.Text);
        Assert.Contains("ADDED HERE", page.Text);
        Assert.Contains(webBase, page.Text);

        // Edit: disable it.
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "edit", RowIndex(page, name)));
        Assert.Contains("Edit source host", page.Text);
        Assert.True(await page.CheckNthAsync(0, false));
        Assert.True(await page.ClickAsync("Save host"));
        Assert.Contains("DISABLED", page.Text);

        // Delete it. github.com has no delete button, so this row's delete index is one less
        // for every built-in row above it.
        var row = RowIndex(page, name);
        var builtInAbove = page.Elements.Where(e => e.Name == "tr").Take(row).Count(r => r.Text.Contains("BUILT IN", StringComparison.Ordinal));
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "delete", row - builtInAbove));
        Assert.DoesNotContain(webBase, page.Text);
        Assert.Empty(page.Errors);
    }

    // TFND-308: an Enterprise Server registered with its own GitHub App. The key field is write-only:
    // refused until it is there, never shown back, and the row says only that a key is stored.
    [SkippableFact]
    public async Task An_admin_registers_an_enterprise_server_with_its_own_github_app()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<SourceHostsPanel>(w, new Dictionary<string, object?>());

        var s = Guid.NewGuid().ToString("N")[..8];
        var name = $"Corp GitHub {s}";
        var web = $"https://ghe-{s}.corp.test";
        Assert.True(await page.ClickAsync("Add a host"));
        Assert.DoesNotContain("Check runs (GitHub App)", page.Text);      // not on Forgejo
        Assert.True(await page.ClickAsync("GitHub Enterprise Server"));
        Assert.Contains("Check runs (GitHub App)", page.Text);
        Assert.True(await page.TypeLabelAsync("Name", name));
        Assert.True(await page.TypeLabelAsync("Web address", web));
        Assert.True(await page.TypeLabelAsync("App id", "31"));
        Assert.True(await page.CheckNthAsync(1, true));                   // 0 = Enabled, 1 = Publish check runs
        Assert.True(await page.ClickAsync("Save host"));
        Assert.Contains("App id and a private key", page.Text);

        string pem;
        using (var rsa = System.Security.Cryptography.RSA.Create(2048)) pem = rsa.ExportPkcs8PrivateKeyPem();
        Assert.True(await page.TypeLabelAsync("App private key (PEM)", pem));
        Assert.True(await page.ClickAsync("Save host"));
        Assert.DoesNotContain("Add source host", page.Text);
        Assert.Contains("on, as tamp.findings", page.Text);
        Assert.Contains($"App 31 → {web}/api/v3/", page.Text);

        // Edit: the key is stored, and never put back in the field.
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "edit", RowIndex(page, name)));
        Assert.Contains("A key is stored", page.Text);
        Assert.DoesNotContain("PRIVATE KEY", page.Text);
        Assert.Equal($"{web}/api/v3/", page.Elements.Single(e => e.Name == "input" && e.Label.Contains("API address", StringComparison.Ordinal)).Attr("value"));
        Assert.True(await page.CheckNthAsync(1, false));
        Assert.True(await page.ClickAsync("Save host"));
        Assert.Contains("off (App 31 configured)", page.Text);
        Assert.Empty(page.Errors);
    }

    // TFND-309: a Forgejo host with a commit-status token. Same rules as the App key: refused on until the
    // token is there, never shown back, and the row says only that one is stored; the help names the scope.
    [SkippableFact]
    public async Task An_admin_turns_on_commit_statuses_for_a_forgejo_host_with_a_token()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<SourceHostsPanel>(w, new Dictionary<string, object?>());

        var s = Guid.NewGuid().ToString("N")[..8];
        var name = $"Lab Forgejo {s}";
        var web = $"http://forgejo-{s}.local";
        const string token = "0123456789abcdef0123456789abcdef01234567";
        Assert.True(await page.ClickAsync("Add a host"));
        Assert.Contains("Commit status", page.Text);                       // Forgejo is the default kind
        Assert.Contains("write:repository", page.Text);
        Assert.True(await page.TypeLabelAsync("Name", name));
        Assert.True(await page.TypeLabelAsync("Web address", web));
        Assert.True(await page.CheckNthAsync(1, true));                   // 0 = Enabled, 1 = Publish commit statuses
        Assert.True(await page.ClickAsync("Save host"));
        Assert.Contains("need a status token", page.Text);

        Assert.True(await page.TypeLabelAsync("Status token", token));
        Assert.True(await page.ClickAsync("Save host"));
        Assert.DoesNotContain("Add source host", page.Text);
        Assert.Contains($"status → {web}/api/v1/", page.Text);
        Assert.DoesNotContain(token, page.Text);

        // Edit: the token is stored and never put back; remove it while switching publishing off.
        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "edit", RowIndex(page, name)));
        Assert.Contains("A token is stored", page.Text);
        Assert.Equal("", page.Elements.Single(e => e.Name == "input" && e.Label.Contains("Status token", StringComparison.Ordinal)).Attr("value"));
        Assert.Equal($"{web}/api/v1/", page.Elements.Single(e => e.Name == "input" && e.Label.Contains("API address", StringComparison.Ordinal)).Attr("value"));
        // With a token stored the remove box sits under the token field: 1 = Remove, 2 = Publish.
        Assert.True(await page.CheckNthAsync(1, true));
        Assert.True(await page.CheckNthAsync(2, false));
        Assert.True(await page.ClickAsync("Save host"));
        Assert.DoesNotContain("Edit source host", page.Text);
        var row = page.Elements.Where(e => e.Name == "tr").ElementAt(RowIndex(page, name)).Text;
        Assert.Contains("off", row);
        Assert.DoesNotContain("token stored", row);
        Assert.Empty(page.Errors);
    }

    [SkippableFact]
    public async Task The_built_in_host_keeps_its_name_and_address_and_cancel_discards()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<SourceHostsPanel>(w, new Dictionary<string, object?>());

        Assert.True(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "edit", RowIndex(page, "github.com")));
        Assert.Contains("GitHub (github.com)", page.Text);              // its kind chip is shown only here
        Assert.Contains("API address: https://api.github.com/", page.Text);   // fixed, not an input
        Assert.True(await page.ClickAsync("GitLab"));                   // ignored: the built-in kind is fixed
        Assert.True(await page.ClickAsync("Cancel"));
        Assert.DoesNotContain("Edit source host", page.Text);
        Assert.Empty(page.Errors);
    }

    [SkippableFact]
    public async Task A_non_administrator_sees_the_list_but_cannot_change_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        await using var page = await PageBRenderHost.RenderAsync<SourceHostsPanel>(w, new Dictionary<string, object?>(), PageBWorld.Lead);

        Assert.Contains("https://github.com", page.Text);
        Assert.False(await page.ClickAsync("Add a host"));
        Assert.False(await page.ClickWhereAsync(e => e.Name == "button" && e.Text == "edit"));
    }
}
