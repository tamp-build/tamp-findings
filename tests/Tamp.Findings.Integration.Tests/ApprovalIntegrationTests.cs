using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Approvals;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Vex;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

// Pending approvals (TFND-116).
//
// The requirement is a GRAMMAR rather than three features: one representation
// used by POA&M, VEX and attestation alike, a pending item whose terminal
// action cannot be triggered twice, and an "awaiting you" that is driven by
// real assignment rather than by role.
[Collection(DatabaseCollection.Name)]
public class ApprovalIntegrationTests
{
    private readonly DatabaseFixture _fx;

    public ApprovalIntegrationTests(DatabaseFixture fx) => _fx = fx;

    [SkippableFact]
    public async Task A_request_makes_the_subject_read_as_pending()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance,
            "PoamItem", world.SubjectId, "The vendor has no patch.");

        var pending = await approvals.ForSubjectAsync("PoamItem", world.SubjectId);

        Assert.NotNull(pending);
        // Beside the terminal-status chip, never instead of it.
        Assert.Equal("pending risk acceptance", pending!.Qualifier);
    }

    [SkippableFact]
    public async Task One_kind_cannot_be_requested_twice_for_the_same_subject()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // Two live requests for one decision would let two people approve the
        // same thing.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);
        var again = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);

        Assert.False(again.Success);
        Assert.False(again.WasDenied);
    }

    [SkippableFact]
    public async Task A_decision_cannot_be_taken_twice()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // TFND-116's acceptance criterion, and the reason a pending state is a
        // row rather than a computed flag.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);

        Assert.True((await approvals.DecideAsync(world.InfoSec, request.Value, approve: true)).Success);
        var second = await approvals.DecideAsync(world.InfoSec, request.Value, approve: false);

        Assert.False(second.Success);
        Assert.Contains("already approved", second.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [SkippableFact]
    public async Task Nobody_approves_their_own_request()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // The whole point of routing a risk acceptance through an approval is
        // that a second person looks at it.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        var request = await approvals.RequestAsync(
            world.InfoSec, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);

        var result = await approvals.DecideAsync(world.InfoSec, request.Value, approve: true);

        Assert.True(result.WasDenied);
    }

    [SkippableFact]
    public async Task An_admin_cannot_approve_a_risk_acceptance()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // AcceptRisk is an Authorizing Official decision that Admin
        // deliberately does not hold — and routing it through an approval must
        // not become a way around that.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);

        var result = await approvals.DecideAsync(world.Admin, request.Value, approve: true);

        Assert.True(result.WasDenied);
    }

    [SkippableFact]
    public async Task A_named_assignee_is_a_real_assignment_not_a_hint()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // Somebody else holding the capability cannot quietly take it instead:
        // the record has to say who was asked and who answered.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance,
            "PoamItem", world.SubjectId, assignedTo: world.OtherInfoSecUserId);

        var result = await approvals.DecideAsync(world.InfoSec, request.Value, approve: true);

        Assert.True(result.WasDenied);
        Assert.Contains("assigned to someone else", result.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [SkippableFact]
    public async Task Awaiting_you_is_driven_by_capability_not_by_role_name()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // An unassigned request counts only for those who actually hold the
        // capability AT ITS SCOPE. A filter matching on role alone would put
        // every InfoSec officer's name on every decision.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);

        var forInfoSec = await approvals.AwaitingAsync(world.InfoSec, world.ResolveFor(world.InfoSec));
        var forLead = await approvals.AwaitingAsync(world.LeadDev, world.ResolveFor(world.LeadDev));

        Assert.Single(forInfoSec);
        // Not the Lead Dev's: they lack AcceptRisk, AND they asked for it.
        Assert.Empty(forLead);
    }

    [SkippableFact]
    public async Task Your_own_request_is_never_awaiting_you()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // You cannot decide it, so it is not waiting on you.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        await approvals.RequestAsync(
            world.InfoSec, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);

        var awaiting = await approvals.AwaitingAsync(world.InfoSec, world.ResolveFor(world.InfoSec));

        Assert.Empty(awaiting);
    }

    [SkippableFact]
    public async Task A_decided_approval_stops_being_pending()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);
        await approvals.DecideAsync(world.InfoSec, request.Value, approve: true);

        Assert.Null(await approvals.ForSubjectAsync("PoamItem", world.SubjectId));
    }

    [SkippableFact]
    public async Task Withdrawing_is_not_a_rejection()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // Nobody said no.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);
        await approvals.CancelAsync(world.LeadDev, request.Value);

        var row = db.PendingApprovals.Single(a => a.Id == request.Value);

        Assert.Equal(ApprovalState.Cancelled, row.State);
        Assert.NotEqual(ApprovalState.Rejected, row.State);
    }

    [SkippableFact]
    public async Task Every_approval_step_is_audited_in_the_risk_class()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // "Approvals belong in the risk class" — TFND-116.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);
        await approvals.DecideAsync(world.InfoSec, request.Value, approve: true);

        var entries = db.AuditEntries.Where(a => a.SubjectId == world.SubjectId).ToArray();

        Assert.Equal(2, entries.Length);
        Assert.All(entries, e => Assert.Equal(AuditClass.Risk, e.Class));
    }

    [SkippableFact]
    public async Task The_grammar_is_the_same_for_vex_and_attestation()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // One representation, used by all three. Three separate pending flags
        // would have produced three slightly different answers to one question.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        var vexSubject = Guid.NewGuid();
        var attestationSubject = Guid.NewGuid();

        await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.VexPublication, "VexStatement", vexSubject);
        await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.AttestationSignOff,
            "AttestationSnapshot", attestationSubject);

        Assert.Equal("pending publication",
            (await approvals.ForSubjectAsync("VexStatement", vexSubject))!.Qualifier);
        Assert.Equal("pending sign-off",
            (await approvals.ForSubjectAsync("AttestationSnapshot", attestationSubject))!.Qualifier);
    }

    [SkippableFact]
    public async Task Pending_states_for_a_page_come_back_in_one_lookup()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();

        var second = Guid.NewGuid();
        await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance, "PoamItem", world.SubjectId);
        await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamCompletion, "PoamItem", second);

        var states = await approvals.ForSubjectsAsync("PoamItem", [world.SubjectId, second, Guid.NewGuid()]);

        Assert.Equal(2, states.Count);
    }

    [SkippableFact]
    public async Task Approving_a_risk_acceptance_moves_the_poam_to_risk_accepted()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // The effect the Elsa design never actually had (ADR 0005 / TFND-164):
        // a YES transitions the subject, in the SAME transaction as the decision.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance,
            "PoamItem", world.PoamItemId, "The vendor has no patch.");
        var decision = await approvals.DecideAsync(world.InfoSec, request.Value, approve: true);
        Assert.True(decision.Success);

        var item = db.PoamItems.Single(p => p.Id == world.PoamItemId);
        Assert.Equal(PoamStatus.RiskAccepted, item.Status);
        Assert.NotNull(item.ClosedAt);
        // Risk acceptance closes the item WITHOUT remediating it.
        Assert.Null(item.ActualCompletionDate);
    }

    [SkippableFact]
    public async Task Rejecting_a_risk_acceptance_leaves_the_poam_open()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // A rejection has no effect to apply — nobody said yes.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamRiskAcceptance,
            "PoamItem", world.PoamItemId);
        var decision = await approvals.DecideAsync(
            world.InfoSec, request.Value, approve: false, note: "Not this quarter — fix it.");
        Assert.True(decision.Success);

        var item = db.PoamItems.Single(p => p.Id == world.PoamItemId);
        Assert.Equal(PoamStatus.Open, item.Status);
        Assert.Null(item.ClosedAt);
    }

    [SkippableFact]
    public async Task Approving_a_completion_closes_the_poam_as_done()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // TFND-118: a second person confirms the remediation; the item closes as
        // genuinely completed (both stamps land).
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamCompletion,
            "PoamItem", world.PoamItemId, "Patched and verified on the latest build.");
        // Admin holds CompletePoamItem and is not the requester.
        var decision = await approvals.DecideAsync(world.Admin, request.Value, approve: true);
        Assert.True(decision.Success);

        var item = db.PoamItems.Single(p => p.Id == world.PoamItemId);
        Assert.Equal(PoamStatus.Completed, item.Status);
        Assert.NotNull(item.ClosedAt);
        Assert.NotNull(item.ActualCompletionDate);
    }

    [SkippableFact]
    public async Task Approving_an_extension_moves_the_committed_date_from_the_payload()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // TFND-119: the proposed date rides on the approval's Payload; the effect
        // applies it, and the item stays live (an extension is not a closure).
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var newDate = new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero);
        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.PoamExtension,
            "PoamItem", world.PoamItemId, justification: "Vendor patch slipped to Q1.",
            payload: newDate.ToString("O"));
        // Admin holds CreatePoamItem (the extension decider capability).
        var decision = await approvals.DecideAsync(world.Admin, request.Value, approve: true);
        Assert.True(decision.Success);

        var item = db.PoamItems.Single(p => p.Id == world.PoamItemId);
        Assert.Equal(newDate, item.ScheduledCompletionDate);
        Assert.Null(item.ClosedAt);
    }

    [SkippableFact]
    public async Task Approving_a_vex_publication_creates_the_published_statement()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // TFND-120: the proposed statement rides on the payload and does not exist
        // until a DIFFERENT publisher approves it, at which point it is created and
        // relieves its CVE.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var advisory = $"CVE-TEST-{Guid.NewGuid():N}"[..18];
        var draft = new VexDraft(advisory, "pkg:nuget/Example", null,
            VexStatementStatus.NotAffected, VexJustification.VulnerableCodeNotPresent,
            "Not reachable in our build.", null);

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.VexPublication,
            "VexStatement", Guid.NewGuid(), justification: "Please publish.",
            payload: JsonSerializer.Serialize(draft));
        // InfoSec officer holds PublishVex and is not the requester.
        var decision = await approvals.DecideAsync(world.InfoSec, request.Value, approve: true);
        Assert.True(decision.Success);

        var created = db.VexStatements.SingleOrDefault(v => v.AdvisoryId == advisory);
        Assert.NotNull(created);
        Assert.Equal(VexStatementStatus.NotAffected, created!.Status);
        Assert.Equal(VexJustification.VulnerableCodeNotPresent, created.Justification);
        // Authorship stays with the requester; the officer published it.
        Assert.Equal(world.LeadDev.UserId, created.AuthorUserId);
    }

    [SkippableFact]
    public async Task Rejecting_a_vex_publication_creates_no_statement()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var advisory = $"CVE-TEST-{Guid.NewGuid():N}"[..18];
        var draft = new VexDraft(advisory, "pkg:nuget/Example", null,
            VexStatementStatus.Fixed, null, null, null);

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.VexPublication,
            "VexStatement", Guid.NewGuid(), payload: JsonSerializer.Serialize(draft));
        await approvals.DecideAsync(world.InfoSec, request.Value, approve: false, note: "Needs analysis.");

        Assert.Empty(db.VexStatements.Where(v => v.AdvisoryId == advisory).ToArray());
    }

    [SkippableFact]
    public async Task Approving_a_sign_off_signs_the_snapshot_under_the_approvers_name()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        // TFND-123: the signature is the APPROVER's act — their name and title
        // (the decision note) are recorded as the signatory on the frozen snapshot.
        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var snap = new AttestationSnapshot
        {
            ProjectId = world.Scope.ProjectId!.Value,
            CommitSha = $"sha-{Guid.NewGuid():N}"[..16],
            DocumentJson = "{}",
            RiskPolicyName = "default",
            Score = 92,
            Band = "A",
            GeneratedByUserId = world.LeadDev.UserId,
        };
        db.AttestationSnapshots.Add(snap);
        await db.SaveChangesAsync();

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.AttestationSignOff,
            "AttestationSnapshot", snap.Id, justification: "Ready for your signature.");
        // InfoSec officer holds ExportAttestation and is not the requester.
        var decision = await approvals.DecideAsync(
            world.InfoSec, request.Value, approve: true, note: "Jane Smith, ISSO");
        Assert.True(decision.Success);

        var signed = db.AttestationSnapshots.Single(s => s.Id == snap.Id);
        Assert.NotNull(signed.SignedAt);
        Assert.Equal("Jane Smith, ISSO", signed.SignedBy);
    }

    [SkippableFact]
    public async Task Rejecting_a_sign_off_leaves_the_snapshot_unsigned()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        var world = await SeedAsync();
        using var scope = _fx.Scope();
        var approvals = scope.ServiceProvider.GetRequiredService<ApprovalService>();
        var db = _fx.Db(scope);

        var snap = new AttestationSnapshot
        {
            ProjectId = world.Scope.ProjectId!.Value,
            CommitSha = $"sha-{Guid.NewGuid():N}"[..16],
            DocumentJson = "{}",
            RiskPolicyName = "default",
            Score = 80,
            Band = "B",
            GeneratedByUserId = world.LeadDev.UserId,
        };
        db.AttestationSnapshots.Add(snap);
        await db.SaveChangesAsync();

        var request = await approvals.RequestAsync(
            world.LeadDev, world.Scope, ApprovalKind.AttestationSignOff, "AttestationSnapshot", snap.Id);
        await approvals.DecideAsync(world.InfoSec, request.Value, approve: false, note: "Rebuild first.");

        var after = db.AttestationSnapshots.Single(s => s.Id == snap.Id);
        Assert.Null(after.SignedAt);
        Assert.Null(after.SignedBy);
    }

    // ---- Seed ---------------------------------------------------------------

    private sealed record World(
        Guid SubjectId, Guid PoamItemId, ScopeTarget Scope, Guid OtherInfoSecUserId,
        Principal Admin, Principal InfoSec, Principal LeadDev)
    {
        /// <summary>
        /// A scope-aware resolver, matching what PrincipalResolver actually
        /// does: roles resolve PER SCOPE, so a capability held on one project
        /// says nothing about another.
        ///
        /// A stub that returned the same principal for every scope would make
        /// "awaiting you" span the whole instance, and every other test's
        /// approvals would show up in this one.
        /// </summary>
        public Func<ScopeTarget, Task<Principal?>> ResolveFor(Principal principal) =>
            target => Task.FromResult(target.ProjectId == Scope.ProjectId ? principal : null);
    }

    private async Task<World> SeedAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);

        var suffix = Guid.NewGuid().ToString("N")[..8];

        var client = new Client { Name = $"apr-client-{suffix}" };
        var project = new Project { ClientId = client.Id, Name = $"apr-project-{suffix}" };
        db.Clients.Add(client);
        db.Projects.Add(project);

        var infosec = new User
        {
            Login = $"apr-infosec-{suffix}", DisplayName = "InfoSec",
            Email = $"apr-infosec-{suffix}@example.test", IsApproved = true,
        };
        var lead = new User
        {
            Login = $"apr-lead-{suffix}", DisplayName = "Lead Dev",
            Email = $"apr-lead-{suffix}@example.test", IsApproved = true,
        };
        var other = new User
        {
            Login = $"apr-other-{suffix}", DisplayName = "Other InfoSec",
            Email = $"apr-other-{suffix}@example.test", IsApproved = true,
        };
        var admin = new User
        {
            Login = $"apr-admin-{suffix}", DisplayName = "Admin",
            Email = $"apr-admin-{suffix}@example.test", IsApproved = true, IsAdmin = true,
        };
        db.Users.AddRange(infosec, lead, other, admin);

        // A real POA&M item for the effect tests: approving a risk-acceptance
        // request must actually move THIS row to Risk accepted. Most tests use
        // the throwaway SubjectId, which needs no backing row.
        var poam = new PoamItem
        {
            ProjectId = project.Id,
            Title = $"apr-weakness-{suffix}",
            WeaknessDescription = "A weakness routed through risk acceptance.",
            Severity = Severity.High,
            Status = PoamStatus.Open,
            ScheduledCompletionDate = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero),
            AuthorUserId = lead.Id,
        };
        db.PoamItems.Add(poam);

        await db.SaveChangesAsync();

        return new World(
            Guid.NewGuid(),
            poam.Id,
            ScopeTarget.Project(client.Id, project.Id),
            other.Id,
            Admin: Principal.For(admin.Id, admin.Login, isAdmin: true, []),
            InfoSec: Principal.For(infosec.Id, infosec.Login, isAdmin: false, [ProjectRole.InfoSecOfficer]),
            LeadDev: Principal.For(lead.Id, lead.Login, isAdmin: false, [ProjectRole.LeadDev]));
    }
}
