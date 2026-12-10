using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.History;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Suppressions;
using Tamp.Findings.Application.Triage;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// Suppression sets against a real database (TFND-314, ADR 0021): who may author and attach, the
/// audit trail, applying a change to findings that already exist (both directions), the expiry
/// sweep honouring and then reopening a set, and an ingest that a set dismisses.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class SuppressionSetIntegrationTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private const string Rule = "typescript:S2245";
    private const string Celebration = "renderer/src/celebration.ts";

    private sealed record World(
        string Tag,
        Guid Admin, Guid LeadA1, Guid IsoA, Guid Viewer,
        Guid ClientA, string ClientAName, Guid A1, string A1Name, Guid A2, string A2Name, Guid ClientB, Guid B1,
        Guid Covered, Guid OtherFile, Guid CriticalCovered, Guid Kev, Guid A2Ticks, Guid B1Covered, Guid Accepted,
        string KevId);

    private async Task<World> SeedAsync()
    {
        var s = Guid.NewGuid().ToString("N")[..8];
        User U(string tag, bool admin = false) => new()
        {
            Login = $"set-{tag}-{s}", DisplayName = tag, Email = $"set-{tag}-{s}@e.test", IsApproved = true, IsAdmin = admin,
        };
        var admin = U("admin", true); var lead = U("lead"); var iso = U("iso"); var viewer = U("viewer");
        var clientA = new Client { Name = $"set-a-{s}" };
        var clientB = new Client { Name = $"set-b-{s}" };
        var a1 = new Project { ClientId = clientA.Id, Name = $"a1-{s}" };
        var a2 = new Project { ClientId = clientA.Id, Name = $"a2-{s}" };
        var b1 = new Project { ClientId = clientB.Id, Name = $"b1-{s}" };
        var kevId = $"CVE-2099-{Random.Shared.Next(10000, 99999)}{s[..2]}";

        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        db.Users.AddRange(admin, lead, iso, viewer);
        db.Clients.AddRange(clientA, clientB);
        db.Projects.AddRange(a1, a2, b1);
        db.ProjectRoleAssignments.AddRange(
            new ProjectRoleAssignment { UserId = lead.Id, Role = ProjectRole.LeadDev, ClientId = clientA.Id, ProjectId = a1.Id },
            new ProjectRoleAssignment { UserId = iso.Id, Role = ProjectRole.InfoSecOfficer, ClientId = clientA.Id });
        db.KevAdvisories.Add(new KevAdvisory { CveId = kevId.ToUpperInvariant(), Product = "fixture" });

        Finding F(ComponentVersion cv, string rule, string? path, Severity sev = Severity.Medium,
            FindingStatus status = FindingStatus.Open, ScannerKind scanner = ScannerKind.SonarQube) => new()
        {
            ComponentVersionId = cv.Id, Hash = Guid.NewGuid().ToString("N"), Scanner = scanner, RuleId = rule,
            Severity = sev, Title = rule, FilePath = path, Status = status,
        };
        var cvA1 = new ComponentVersion { ProjectId = a1.Id, VersionString = "1.0", CommitSha = Sha(), BranchName = "main" };
        var cvA2 = new ComponentVersion { ProjectId = a2.Id, VersionString = "1.0", CommitSha = Sha(), BranchName = "main" };
        var cvB1 = new ComponentVersion { ProjectId = b1.Id, VersionString = "1.0", CommitSha = Sha(), BranchName = "main" };
        db.ComponentVersions.AddRange(cvA1, cvA2, cvB1);
        var covered = F(cvA1, Rule, Celebration);
        var other = F(cvA1, Rule, "renderer/src/game.ts");
        var critical = F(cvA1, Rule, "renderer/src/celebration.ts", Severity.Critical);
        // On an entry's path and among its rule ids, so only the KEV exclusion keeps it open.
        var kev = F(cvA1, kevId.ToLowerInvariant(), "web/src/celebration.ts", Severity.High, scanner: ScannerKind.OsvScanner);
        var ticks = F(cvA2, Rule, "cardfx/src/ticks.ts");
        var foreign = F(cvB1, Rule, Celebration);
        var accepted = F(cvA1, Rule, "lib/celebration.ts", status: FindingStatus.Accepted);
        db.Findings.AddRange(covered, other, critical, kev, ticks, foreign, accepted);
        await db.SaveChangesAsync();

        return new World(s, admin.Id, lead.Id, iso.Id, viewer.Id,
            clientA.Id, clientA.Name, a1.Id, a1.Name, a2.Id, a2.Name, clientB.Id, b1.Id,
            covered.Id, other.Id, critical.Id, kev.Id, ticks.Id, foreign.Id, accepted.Id, kevId.ToLowerInvariant());
    }

    private static string Sha() => (Guid.NewGuid().ToString("N") + "00000000")[..40];

    private static SuppressionSetDraft Draft(World w, string? name = null, DateTimeOffset? reviewBy = null, bool withTicks = true) =>
        new(name ?? $"Cosmetic randomness {w.Tag}", "Outcomes are dealt server-side from a CSPRNG seed.", null, reviewBy,
            withTicks
                ? [new([Rule, "javascript:S2245", w.KevId], "**/celebration.ts"), new([Rule], "cardfx/src/{sounds,ticks}.ts")]
                : [new([Rule, "javascript:S2245", w.KevId], "**/celebration.ts")]);

    private async Task<T> With<T>(Func<SuppressionSetService, Task<T>> act)
    {
        using var scope = _fx.Scope();
        return await act(scope.ServiceProvider.GetRequiredService<SuppressionSetService>());
    }

    private async Task<Guid> CreateAsync(World w, SuppressionSetDraft? draft = null)
    {
        var r = await With(s => s.SaveAsync(w.Admin, null, draft ?? Draft(w)));
        Assert.True(r.Success, r.Error);
        return r.Value;
    }

    private async Task<FindingStatus> StatusAsync(Guid findingId)
    {
        using var scope = _fx.Scope();
        return await _fx.Db(scope).Findings.AsNoTracking().Where(f => f.Id == findingId).Select(f => f.Status).SingleAsync();
    }

    private async Task<List<AuditEntry>> AuditAsync(Func<AuditEntry, bool> where)
    {
        using var scope = _fx.Scope();
        return (await _fx.Db(scope).AuditEntries.AsNoTracking().ToListAsync()).Where(where).ToList();
    }

    // ---- authoring the library -----------------------------------------------------------------

    [SkippableFact]
    public async Task An_instance_admin_creates_a_set_and_the_creation_is_audited_as_risk()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var id = await CreateAsync(w);

        var row = (await With(s => s.ListAsync())).Single(r => r.Id == id);
        Assert.Equal(2, row.EntryCount);
        Assert.Equal(0, row.AttachmentCount);
        Assert.StartsWith("set-admin-", row.OwnerLogin, StringComparison.Ordinal);

        var audit = Assert.Single(await AuditAsync(a => a.SubjectId == id));
        Assert.Equal(AuditActions.SuppressionSetCreated, audit.Action);
        Assert.Equal(AuditClass.Risk, audit.Class);
        Assert.True(audit.ActorWasAdmin);
        Assert.Contains("**/celebration.ts", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains("attached nowhere", audit.Detail!, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task Only_an_instance_admin_may_author_or_reconfirm_a_set()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        // A client-wide InfoSec Officer holds AuthorSuppression everywhere under the client, and
        // still may not author a set: a set's entries reach every tenant it is attached to.
        var denied = await With(s => s.SaveAsync(w.IsoA, null, Draft(w)));
        Assert.True(denied.WasDenied);
        Assert.Contains("instance administrator", denied.Error, StringComparison.Ordinal);

        var id = await CreateAsync(w);
        Assert.True((await With(s => s.SaveAsync(w.LeadA1, id, Draft(w)))).WasDenied);
        Assert.True((await With(s => s.ReconfirmAsync(w.IsoA, id, DateTimeOffset.UtcNow.AddDays(30), null))).WasDenied);
        Assert.True((await With(s => s.SaveAsync(Guid.NewGuid(), null, Draft(w)))).WasDenied);   // nobody
    }

    [SkippableFact]
    public async Task A_set_is_refused_without_a_justification_a_path_or_a_rule_or_with_a_glob_that_names_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        async Task<string?> Error(SuppressionSetDraft d) => (await With(s => s.SaveAsync(w.Admin, null, d))).Error;

        Assert.Contains("justification is required", await Error(Draft(w) with { Justification = " " }), StringComparison.Ordinal);
        Assert.Contains("needs a name", await Error(Draft(w) with { Name = "" }), StringComparison.Ordinal);
        Assert.Contains("at least one entry", await Error(Draft(w) with { Entries = [] }), StringComparison.Ordinal);
        Assert.Contains("rule-everywhere", await Error(Draft(w) with { Entries = [new([Rule], "**/*.ts")] }), StringComparison.Ordinal);
        Assert.Contains("needs a path glob", await Error(Draft(w) with { Entries = [new([Rule], "")] }), StringComparison.Ordinal);
        Assert.Contains("at least one rule id", await Error(Draft(w) with { Entries = [new([" "], "src/x.ts")] }), StringComparison.Ordinal);
        Assert.Contains("matched exactly", await Error(Draft(w) with { Entries = [new(["typescript:*"], "src/x.ts")] }), StringComparison.Ordinal);
        Assert.Contains("not a rule id", await Error(Draft(w) with { Entries = [new(["a b"], "src/x.ts")] }), StringComparison.Ordinal);
        Assert.Contains("No approved user", await Error(Draft(w) with { OwnerLogin = "nobody-" + w.Tag }), StringComparison.Ordinal);
        Assert.Contains("in the past", await Error(Draft(w, reviewBy: DateTimeOffset.UtcNow.AddDays(-1))), StringComparison.Ordinal);

        await CreateAsync(w);
        Assert.Contains("already exists", await Error(Draft(w) with { Name = Draft(w).Name.ToUpperInvariant() }), StringComparison.Ordinal);
    }

    // ---- attaching: AuthorSuppression at the attachment's scope --------------------------------

    [SkippableFact]
    public async Task A_lead_dev_on_project_A1_may_attach_to_A1_but_not_to_A2_or_to_the_client()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);

        var a2 = await With(s => s.AttachAsync(w.LeadA1, set, null, w.A2, "noise"));
        Assert.True(a2.WasDenied, a2.Error);
        var client = await With(s => s.AttachAsync(w.LeadA1, set, w.ClientA, null, "noise"));
        Assert.True(client.WasDenied, client.Error);
        // A client id next to the project id buys nothing — it is checked against the project's own.
        var mismatched = await With(s => s.AttachAsync(w.LeadA1, set, w.ClientB, w.A1, "noise"));
        Assert.False(mismatched.Success);
        Assert.Contains("not under that client", mismatched.Error, StringComparison.Ordinal);

        var a1 = await With(s => s.AttachAsync(w.LeadA1, set, w.ClientA, w.A1, "cosmetic animation only"));
        Assert.True(a1.Success, a1.Error);

        using var scope = _fx.Scope();
        var row = await _fx.Db(scope).SuppressionSetAttachments.AsNoTracking().SingleAsync(a => a.Id == a1.Value);
        Assert.Equal(w.ClientA, row.ClientId);
        Assert.Equal(w.A1, row.ProjectId);
        Assert.Equal(w.LeadA1, row.AttachedByUserId);
    }

    [SkippableFact]
    public async Task A_client_level_infosec_officer_attaches_to_the_whole_client_and_a_viewer_attaches_nowhere()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);

        Assert.True((await With(s => s.AttachAsync(w.Viewer, set, null, w.A1, "noise"))).WasDenied);
        Assert.True((await With(s => s.AttachAsync(w.IsoA, set, w.ClientB, null, "noise"))).WasDenied);   // another tenant
        Assert.Contains("client or a project", (await With(s => s.AttachAsync(w.Admin, set, null, null, "noise"))).Error, StringComparison.Ordinal);
        Assert.Contains("reason is required", (await With(s => s.AttachAsync(w.IsoA, set, w.ClientA, null, " "))).Error, StringComparison.Ordinal);
        Assert.Contains("does not exist", (await With(s => s.AttachAsync(w.IsoA, Guid.NewGuid(), w.ClientA, null, "r"))).Error, StringComparison.Ordinal);

        var ok = await With(s => s.AttachAsync(w.IsoA, set, w.ClientA, null, "every game ships the same file"));
        Assert.True(ok.Success, ok.Error);
        Assert.Contains("already attached", (await With(s => s.AttachAsync(w.IsoA, set, w.ClientA, null, "again"))).Error, StringComparison.Ordinal);

        var audit = Assert.Single(await AuditAsync(a => a.Action == AuditActions.SuppressionSetAttached && a.SubjectId == set));
        Assert.Equal(AuditClass.Risk, audit.Class);
        Assert.Equal(w.ClientA, audit.ClientId);
        Assert.Null(audit.ProjectId);
        Assert.Contains("every project", audit.Detail!, StringComparison.Ordinal);
    }

    // ---- applying to existing findings ---------------------------------------------------------

    [SkippableFact]
    public async Task Attaching_suppresses_what_the_set_covers_at_once_and_never_an_excluded_or_foreign_finding()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);
        var started = DateTimeOffset.UtcNow;

        var r = await With(s => s.AttachAsync(w.LeadA1, set, null, w.A1, "cosmetic"));
        Assert.True(r.Success, r.Error);

        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.OtherFile));         // the rule, elsewhere
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.CriticalCovered));   // Critical: never a set's
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Kev));               // KEV-listed: never a set's
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.A2Ticks));           // a sibling project
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.B1Covered));         // another tenant
        Assert.Equal(FindingStatus.Accepted, await StatusAsync(w.Accepted));      // a signed decision, untouched

        var re = Assert.Single(await AuditAsync(a => a.Action == AuditActions.FindingsSuppressionReevaluated && a.ProjectId == w.A1));
        Assert.Equal(AuditClass.Risk, re.Class);
        Assert.Contains("1 finding row(s) suppressed, 0 reopened", re.Detail!, StringComparison.Ordinal);

        // The project's stored status was re-derived after the change (TFND-304).
        using var scope = _fx.Scope();
        var status = await _fx.Db(scope).ProjectStatuses.AsNoTracking().SingleAsync(p => p.ProjectId == w.A1);
        Assert.True(status.ComputedAt >= started.AddSeconds(-1));
    }

    [SkippableFact]
    public async Task Detaching_reopens_what_the_set_covered_and_keeps_the_row()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);
        var attachment = (await With(s => s.AttachAsync(w.IsoA, set, w.ClientA, null, "cosmetic"))).Value;
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.A2Ticks));

        // A Lead Dev on A1 holds nothing at the client, so cannot lift a client-wide attachment.
        Assert.True((await With(s => s.DetachAsync(w.LeadA1, attachment, null))).WasDenied);

        var r = await With(s => s.DetachAsync(w.IsoA, attachment, "the animation now uses the seeded RNG"));
        Assert.True(r.Success && r.Value, r.Error);
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.A2Ticks));

        // Idempotent, and an unknown id is "not found", not an error.
        Assert.True((await With(s => s.DetachAsync(w.IsoA, attachment, null))).Value);
        Assert.False((await With(s => s.DetachAsync(w.IsoA, Guid.NewGuid(), null))).Value);

        using var scope = _fx.Scope();
        var row = await _fx.Db(scope).SuppressionSetAttachments.AsNoTracking().SingleAsync(a => a.Id == attachment);
        Assert.NotNull(row.DetachedAt);
        Assert.Equal(w.IsoA, row.DetachedByUserId);

        var audit = Assert.Single(await AuditAsync(a => a.Action == AuditActions.SuppressionSetDetached && a.SubjectId == set));
        Assert.Contains("seeded RNG", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains("attached by", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains(await AuditAsync(a => a.Action == AuditActions.FindingsSuppressionReevaluated && a.ProjectId == w.A2),
            a => a.Detail!.Contains("0 finding row(s) suppressed, 1 reopened", StringComparison.Ordinal));
    }

    [SkippableFact]
    public async Task Editing_a_set_applies_at_once_and_the_audit_row_names_every_client_and_project_it_reaches()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);
        Assert.True((await With(s => s.AttachAsync(w.IsoA, set, w.ClientA, null, "every game"))).Success);
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.A2Ticks));

        // Narrow it: drop the cardfx entry. What only that entry covered reopens now, not at the next build.
        var edit = await With(s => s.SaveAsync(w.Admin, set, Draft(w, withTicks: false)));
        Assert.True(edit.Success, edit.Error);
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.A2Ticks));
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));

        var audit = Assert.Single(await AuditAsync(a => a.Action == AuditActions.SuppressionSetUpdated && a.SubjectId == set));
        Assert.Equal(AuditClass.Risk, audit.Class);
        Assert.Contains($"client {w.ClientAName} (every project: ", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains(w.A1Name, audit.Detail!, StringComparison.Ordinal);
        Assert.Contains(w.A2Name, audit.Detail!, StringComparison.Ordinal);
        Assert.Contains("→", audit.Detail!, StringComparison.Ordinal);   // before → after

        // Saving it unchanged says so rather than repeating the description.
        Assert.True((await With(s => s.SaveAsync(w.Admin, set, Draft(w, withTicks: false)))).Success);
        Assert.Contains(await AuditAsync(a => a.Action == AuditActions.SuppressionSetUpdated && a.SubjectId == set),
            a => a.Detail!.Contains("saved unchanged", StringComparison.Ordinal));
    }

    // ---- the review lifecycle and the expiry sweep ---------------------------------------------

    [SkippableFact]
    public async Task The_sweep_keeps_what_a_live_set_covers_reopens_it_when_the_review_lapses_and_reconfirming_restores_it()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w, Draft(w, reviewBy: DateTimeOffset.UtcNow.AddDays(30)));
        Assert.True((await With(s => s.AttachAsync(w.LeadA1, set, null, w.A1, "cosmetic"))).Success);

        // Live: the hourly sweep must not reopen a set-dismissed finding.
        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>().SweepAsync(DateTimeOffset.UtcNow);
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));

        // Lapsed: the date passed (written directly — the service refuses a past date).
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            await db.SuppressionSets.Where(x => x.Id == set)
                .ExecuteUpdateAsync(x => x.SetProperty(p => p.ReviewBy, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }
        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>().SweepAsync(DateTimeOffset.UtcNow);
        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
        var reopened = Assert.Single(await AuditAsync(a => a.SubjectId == w.Covered && a.Action == "finding.suppression_expired"));
        Assert.Contains($"suppression set \"Cosmetic randomness {w.Tag}\"", reopened.Detail!, StringComparison.Ordinal);
        Assert.Contains("review date", reopened.Detail!, StringComparison.Ordinal);

        // An edit may not quietly move a lapsed date: re-confirming is its own decision.
        var sneaky = await With(s => s.SaveAsync(w.Admin, set, Draft(w, reviewBy: DateTimeOffset.UtcNow.AddDays(60))));
        Assert.Contains("Re-confirm", sneaky.Error, StringComparison.Ordinal);
        Assert.Contains("future", (await With(s => s.ReconfirmAsync(w.Admin, set, DateTimeOffset.UtcNow.AddDays(-1), null))).Error, StringComparison.Ordinal);

        var re = await With(s => s.ReconfirmAsync(w.Admin, set, DateTimeOffset.UtcNow.AddDays(90), "checked: still the seeded deal"));
        Assert.True(re.Success, re.Error);
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));
        var audit = Assert.Single(await AuditAsync(a => a.Action == AuditActions.SuppressionSetReconfirmed && a.SubjectId == set));
        Assert.Contains("(lapsed)", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains("still the seeded deal", audit.Detail!, StringComparison.Ordinal);
        Assert.Contains($"project {w.ClientAName}/{w.A1Name}", audit.Detail!, StringComparison.Ordinal);

        var row = (await With(s => s.ListAsync())).Single(r => r.Id == set);
        Assert.False(row.Lapsed);
        Assert.NotNull(row.ConfirmedAt);
        Assert.StartsWith("set-admin-", row.ConfirmedBy, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task A_finding_a_set_covers_that_later_turns_critical_is_reopened_by_the_sweep_with_the_reason()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);
        Assert.True((await With(s => s.AttachAsync(w.LeadA1, set, null, w.A1, "cosmetic"))).Success);
        Assert.Equal(FindingStatus.Suppressed, await StatusAsync(w.Covered));

        using (var scope = _fx.Scope())
            await _fx.Db(scope).Findings.Where(f => f.Id == w.Covered)
                .ExecuteUpdateAsync(x => x.SetProperty(f => f.Severity, Severity.Critical));
        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>().SweepAsync(DateTimeOffset.UtcNow);

        Assert.Equal(FindingStatus.Open, await StatusAsync(w.Covered));
        var audit = Assert.Single(await AuditAsync(a => a.SubjectId == w.Covered && a.Action == "finding.suppression_expired"));
        Assert.Contains("Critical severity", audit.Detail!, StringComparison.Ordinal);
    }

    // ---- visibility of what a set does ---------------------------------------------------------

    [SkippableFact]
    public async Task The_set_page_counts_coverage_per_project_and_hides_attachments_the_viewer_cannot_see()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);
        Assert.True((await With(s => s.AttachAsync(w.IsoA, set, w.ClientA, null, "every game"))).Success);
        Assert.True((await With(s => s.AttachAsync(w.Admin, set, null, w.B1, "same file"))).Success);

        var all = await With(s => s.GetAsync(set, VisibleSet.Everything));
        Assert.NotNull(all);
        Assert.Equal(2, all!.Attachments.Count);
        Assert.Equal(0, all.HiddenAttachments);
        var client = all.Attachments.Single(a => a.ProjectId is null);
        // A1: celebration covered; the Critical one and the KEV one matched but excluded.
        Assert.Contains(client.Coverage, c => c.ProjectId == w.A1 && c.Covered == 1 && c.Excluded == 2);
        Assert.Contains(client.Coverage, c => c.ProjectId == w.A2 && c.Covered == 1 && c.Excluded == 0);

        var onlyA1 = new VisibleSet(false, new HashSet<Guid>(), new HashSet<Guid> { w.A1 });
        var partial = await With(s => s.GetAsync(set, onlyA1));
        Assert.Empty(partial!.Attachments);          // the client attachment is the client's to see
        Assert.Equal(2, partial.HiddenAttachments);
        Assert.Null(await With(s => s.GetAsync(Guid.NewGuid(), VisibleSet.Everything)));

        // On a project: its own and its client's attachments, marked by tier, with coverage here.
        var atA1 = await With(s => s.AttachmentsAtAsync(w.ClientA, w.A1));
        var only = Assert.Single(atA1);
        Assert.Null(only.ProjectId);
        Assert.Equal(1, Assert.Single(only.Coverage).Covered);
        Assert.Equal(w.ClientA, await With(s => s.ClientOfAsync(w.A1)));
        Assert.Empty(await With(s => s.AttachmentsAtAsync(w.ClientB, null)).ContinueWith(t => t.Result.Where(a => a.ProjectId != w.B1)));
    }

    [SkippableFact]
    public async Task Triage_and_history_name_the_set_and_the_entry_that_dismissed_a_finding()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);
        Assert.True((await With(s => s.AttachAsync(w.LeadA1, set, null, w.A1, "cosmetic"))).Success);

        using var scope = _fx.Scope();
        var view = await scope.ServiceProvider.GetRequiredService<FindingTriageService>().LoadAsync(w.A1, null, "sastLow");
        var row = Assert.Single(view.Dismissed, r => r.FindingId == w.Covered);
        Assert.Equal($"suppression set \"Cosmetic randomness {w.Tag}\" ({Rule}, javascript:S2245, {w.KevId} in **/celebration.ts)", row.SuppressedBy);
        Assert.DoesNotContain(view.Active, r => r.SuppressedBy is not null);

        var history = await scope.ServiceProvider.GetRequiredService<FindingHistoryQuery>().LoadAsync(w.A1, "sastLow");
        Assert.Contains(history.Rows, r => r.Dismissal is { } d && d.How == $"suppressed by set \"Cosmetic randomness {w.Tag}\""
                                            && d.Reason!.Contains("CSPRNG", StringComparison.Ordinal));
    }

    // ---- ingest --------------------------------------------------------------------------------

    [SkippableFact]
    public async Task An_ingest_into_a_project_with_a_set_attached_dismisses_what_the_set_covers()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();
        var set = await CreateAsync(w);
        Assert.True((await With(s => s.AttachAsync(w.IsoA, set, w.ClientA, null, "every game"))).Success);

        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(w.A2, "set-ingest", w.Admin, default)).Plaintext;
        using var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var sha = Sha();
        var resp = await http.PostAsJsonAsync("/ingest/findings", new
        {
            client = w.ClientAName, project = w.A2Name, version = "2.0.0", commitSha = sha, branch = "main", scanner = "SonarQube",
            findings = new object[]
            {
                new { ruleId = Rule, severity = "Medium", title = "Math.random", filePath = "games/hearts/renderer/src/celebration.ts", line = 10, snippet = "Math.random()" },
                new { ruleId = "javascript:S2245", severity = "Low", title = "Math.random", filePath = "./cardfx/src/sounds.ts", line = 3, snippet = "Math.random()" },
                new { ruleId = Rule, severity = "Medium", title = "Math.random", filePath = "server/src/deal.ts", line = 7, snippet = "Math.random()" },
                new { ruleId = Rule, severity = "Critical", title = "Math.random", filePath = "renderer/src/celebration.ts", line = 99, snippet = "crit()" },
            },
        });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.Equal(1, body.GetProperty("findingsSuppressed").GetInt32());

        using var check = _fx.Scope();
        var rows = await _fx.Db(check).Findings.AsNoTracking()
            .Where(f => f.ComponentVersion!.ProjectId == w.A2 && f.ComponentVersion.CommitSha == sha)
            .Select(f => new { f.FilePath, f.RuleId, f.Status }).ToListAsync();
        Assert.Equal(FindingStatus.Suppressed, rows.Single(r => r.FilePath!.EndsWith("hearts/renderer/src/celebration.ts")).Status);
        // javascript:S2245 is not on the cardfx entry, so sounds.ts stays open.
        Assert.Equal(FindingStatus.Open, rows.Single(r => r.FilePath == "./cardfx/src/sounds.ts").Status);
        Assert.Equal(FindingStatus.Open, rows.Single(r => r.FilePath == "server/src/deal.ts").Status);
        Assert.Equal(FindingStatus.Open, rows.Single(r => r.FilePath == "renderer/src/celebration.ts").Status);   // Critical

        // The next build of the same code stays dismissed, and the sweep leaves it alone.
        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<SuppressionExpiryService>().SweepAsync(DateTimeOffset.UtcNow);
        using var again = _fx.Scope();
        Assert.Equal(FindingStatus.Suppressed, await _fx.Db(again).Findings.AsNoTracking()
            .Where(f => f.ComponentVersion!.ProjectId == w.A2 && f.ComponentVersion.CommitSha == sha && f.FilePath!.EndsWith("hearts/renderer/src/celebration.ts"))
            .Select(f => f.Status).SingleAsync());
    }

    // ---- the re-evaluation service on its own --------------------------------------------------

    [SkippableFact]
    public async Task Reevaluation_with_nothing_to_do_changes_nothing_and_writes_no_audit()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await SeedAsync();

        using var scope = _fx.Scope();
        var svc = scope.ServiceProvider.GetRequiredService<SuppressionReevaluationService>();
        Assert.Same(ReevaluationResult.None, await svc.ReevaluateAsync([], null, "nothing"));
        Assert.Same(ReevaluationResult.None, await svc.ReevaluateAsync([w.A1], [], "nothing"));
        Assert.Same(ReevaluationResult.None, await svc.ReevaluateAsync([Guid.NewGuid()], null, "nothing"));
        var none = await svc.ReevaluateAsync([w.A1, w.A2], null, "no set attached");
        Assert.Equal(0, none.Suppressed + none.Reopened);
        Assert.Empty(await AuditAsync(a => a.Action == AuditActions.FindingsSuppressionReevaluated && a.ProjectId == w.A1));
    }
}
