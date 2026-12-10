using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Api.Authentication;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Policy;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Api.Endpoints;

// DTOs --------------------------------------------------------------------

public sealed record RiskPolicySummary(
    Guid Id, string Name, string? Description, bool IsDefault, bool IsSeeded,
    DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

// Per-control disposition authoring on a project (ADR 0009 project layer).
public sealed record SetControlDispositionsRequest(IReadOnlyList<ControlDispositionInput> Dispositions);
public sealed record ControlDispositionInput(
    IReadOnlyList<string> ControlIds,
    string Kind,                        // "Gated" | "Inherited" | "NotApplicable"
    string? Justification = null,       // required for Inherited/NotApplicable; by convention carries the code reference
    string? InheritedFrom = null,       // required for Inherited
    IReadOnlyList<string>? Gates = null);
public sealed record ControlDispositionsResult(int InScope, int Gated, int Inherited, int NotApplicable, int Unmapped);

// A downgrade the authoring path refused, and what it would have weakened (TFND-219).
public sealed record DowngradeRefusal(
    string ControlId, string Proposed, string Inherited, string InheritedSource);
public sealed record DowngradeRefusedResult(
    string Message, IReadOnlyList<DowngradeRefusal> Conflicts);

public sealed record RequestDowngradeRequest(
    string ControlId,
    string Kind,                        // "Inherited" | "NotApplicable" | "Gated"
    string Justification,               // what the reviewer decides on
    string? InheritedFrom = null);
public sealed record DowngradeRequestedResult(Guid ApprovalId, string ControlId, string Qualifier);

public sealed record RiskPolicyFull(
    Guid Id, string Name, string? Description, bool IsDefault, bool IsSeeded,
    RiskPolicyConfig Config,
    DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

public sealed record CreateRiskPolicyRequest(string Name, string? Description, RiskPolicyConfig Config);
public sealed record UpdateRiskPolicyRequest(string? Name, string? Description, RiskPolicyConfig? Config);
public sealed record ClonePolicyRequest(string Name);
public sealed record AssignPolicyRequest(Guid? PolicyId);

// Project-scoped read shape: inherited policy resolution plus the
// effective policy id/name so the SPA can render "(inherited from
// <name>)" without a second round-trip.
public sealed record ProjectPolicyAndGatesView(
    Guid? AssignedPolicyId,           // null when inheriting
    Guid EffectivePolicyId,           // resolved (project ?? client ?? default)
    string EffectivePolicyName,
    bool EffectiveFromProject,
    bool EffectiveFromClient,
    ProjectGatesConfig Gates);

public sealed record UpdateGatesRequest(ProjectGatesConfig Gates);

// --------------------------------------------------------------------------

public static class RiskPolicyEndpoints
{
    public static IEndpointRouteBuilder MapRiskPolicies(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("").WithTags("RiskPolicies");

        g.MapGet("/risk-policies", ListAsync)
         .WithSummary("List all risk policies (metadata only). Anyone with a session can read this so the SPA can populate the selector.");
        g.MapGet("/risk-policies/{id:guid}", GetAsync)
         .WithSummary("Full policy including the config blob.");

        // Admin-gated mutations.
        g.MapPost("/risk-policies", CreateAsync)
         .WithSummary("Create a new policy from scratch. Admin only.");
        g.MapPost("/risk-policies/{id:guid}/clone", CloneAsync)
         .WithSummary("Clone an existing policy under a new name (handy starting point for customising the seed). Admin only.");
        g.MapPatch("/risk-policies/{id:guid}", UpdateAsync)
         .WithSummary("Edit a policy in place. Admin only.");
        g.MapDelete("/risk-policies/{id:guid}", DeleteAsync)
         .WithSummary("Delete a policy. Cannot delete the default. Admin only. Any client/project pointing at the deleted policy falls back to default (FK SetNull).");
        g.MapPost("/risk-policies/{id:guid}/set-default", SetDefaultAsync)
         .WithSummary("Make this policy the system default. Atomically clears the previous default. Admin only.");

        // Scope assignment.
        g.MapPatch("/clients/{clientId:guid}/policy", AssignClientAsync)
         .WithSummary("Set or clear the risk policy on a client. Admin only (project-owner check lands with TFND-3).");
        g.MapPatch("/projects/{projectId:guid}/policy", AssignProjectAsync)
         .WithSummary("Set or clear the risk policy on a project.");
        g.MapGet("/projects/{projectId:guid}/policy-and-gates", GetProjectPolicyAndGatesAsync)
         .WithSummary("Project policy assignment + effective policy + gates config — one round-trip for the Project Settings dialog.");
        g.MapPost("/projects/{projectId:guid}/policy/fork", ForkProjectPolicyAsync)
         .WithSummary("Clone the project's current effective policy into a new RiskPolicy and assign it to the project. Used by the 'Override' button when disconnecting from the inherited policy.");
        g.MapPatch("/projects/{projectId:guid}/gates", UpdateProjectGatesAsync)
         .WithSummary("Replace the per-project gates config.");
        g.MapPatch("/projects/{projectId:guid}/control-dispositions", SetProjectControlDispositionsAsync)
         .WithSummary("Author per-control dispositions on a project (own/inherit/N-A + justification). Upserts one project-layer assertion per control id. Fills an Unmapped control or upgrades one to owned; a disposition that WEAKENS a stricter template/archetype/client default is refused with 409 and the conflicts named — request it instead. Admin only. Returns the updated coverage roll-up.");
        g.MapPost("/projects/{projectId:guid}/control-dispositions/downgrades", RequestControlDowngradeAsync)
         .WithSummary("Request a project disposition that weakens a stricter inherited default (ADR 0015 §5). Needs AcceptRisk to approve — which Admin deliberately does not hold — and only an approval writes the override. One request per control.");

        return app;
    }

    // ---- Read paths (anyone authenticated) ------------------------------

    private static async Task<Ok<IReadOnlyList<RiskPolicySummary>>> ListAsync(FindingsDbContext db, CancellationToken ct)
    {
        var rows = await db.RiskPolicies.AsNoTracking()
            .OrderByDescending(p => p.IsDefault).ThenBy(p => p.Name)
            .Select(p => new RiskPolicySummary(
                p.Id, p.Name, p.Description, p.IsDefault, p.IsSeeded,
                p.CreatedAt, p.UpdatedAt))
            .ToListAsync(ct);
        return TypedResults.Ok((IReadOnlyList<RiskPolicySummary>)rows);
    }

    private static async Task<IResult> GetAsync(Guid id, FindingsDbContext db, CancellationToken ct)
    {
        var p = await db.RiskPolicies.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
        if (p is null) return Results.NotFound();
        return Results.Ok(new RiskPolicyFull(
            p.Id, p.Name, p.Description, p.IsDefault, p.IsSeeded,
            p.Config, p.CreatedAt, p.UpdatedAt));
    }

    // ---- Write paths (admin gate) ---------------------------------------

    private static async Task<IResult> CreateAsync(CreateRiskPolicyRequest req, HttpContext ctx, FindingsDbContext db, CancellationToken ct)
    {
        var (user, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;
        if (string.IsNullOrWhiteSpace(req.Name)) return Results.BadRequest("name required");
        if (req.Config is null || req.Config.SchemaVersion < 1) return Results.BadRequest("config invalid");

        var p = new RiskPolicy
        {
            Name = req.Name.Trim(),
            Description = req.Description,
            Config = req.Config,
            CreatedByUserId = user!.Id,
        };
        db.RiskPolicies.Add(p);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException) { return Results.Conflict("policy name already exists"); }

        return Results.Created($"/risk-policies/{p.Id}", new RiskPolicyFull(
            p.Id, p.Name, p.Description, p.IsDefault, p.IsSeeded, p.Config, p.CreatedAt, p.UpdatedAt));
    }

    private static async Task<IResult> CloneAsync(Guid id, ClonePolicyRequest req, HttpContext ctx, FindingsDbContext db, CancellationToken ct)
    {
        var (user, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;
        if (string.IsNullOrWhiteSpace(req.Name)) return Results.BadRequest("name required");

        var src = await db.RiskPolicies.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id, ct);
        if (src is null) return Results.NotFound();

        var clone = new RiskPolicy
        {
            Name = req.Name.Trim(),
            Description = src.Description,
            Config = src.Config,
            CreatedByUserId = user!.Id,
        };
        db.RiskPolicies.Add(clone);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException) { return Results.Conflict("policy name already exists"); }

        return Results.Created($"/risk-policies/{clone.Id}", new RiskPolicyFull(
            clone.Id, clone.Name, clone.Description, clone.IsDefault, clone.IsSeeded,
            clone.Config, clone.CreatedAt, clone.UpdatedAt));
    }

    private static async Task<IResult> UpdateAsync(Guid id, UpdateRiskPolicyRequest req, HttpContext ctx, FindingsDbContext db,
        Tamp.Findings.Application.Projects.ProjectStatusService status, CancellationToken ct)
    {
        var (_, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;

        var p = await db.RiskPolicies.FirstOrDefaultAsync(x => x.Id == id, ct);
        if (p is null) return Results.NotFound();

        if (req.Name is { } n && !string.IsNullOrWhiteSpace(n)) p.Name = n.Trim();
        if (req.Description is not null) p.Description = string.IsNullOrWhiteSpace(req.Description) ? null : req.Description;
        if (req.Config is not null)
        {
            if (req.Config.SchemaVersion < 1) return Results.BadRequest("config schemaVersion invalid");
            p.Config = req.Config;
        }
        p.UpdatedAt = DateTimeOffset.UtcNow;

        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException) { return Results.Conflict("policy name conflict"); }
        status.EverythingChanged();   // TFND-304: every project scored by it moves
        return Results.Ok(new RiskPolicyFull(p.Id, p.Name, p.Description, p.IsDefault, p.IsSeeded, p.Config, p.CreatedAt, p.UpdatedAt));
    }

    private static async Task<IResult> DeleteAsync(Guid id, HttpContext ctx, FindingsDbContext db,
        Tamp.Findings.Application.Projects.ProjectStatusService status, CancellationToken ct)
    {
        var (_, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;
        var p = await db.RiskPolicies.FirstOrDefaultAsync(x => x.Id == id, ct);
        if (p is null) return Results.NotFound();
        if (p.IsDefault) return Results.Conflict("cannot delete the default policy; set another default first");
        db.RiskPolicies.Remove(p);
        await db.SaveChangesAsync(ct);
        status.EverythingChanged();   // TFND-304: its projects fall through to the next policy
        return Results.NoContent();
    }

    private static async Task<IResult> SetDefaultAsync(Guid id, HttpContext ctx, FindingsDbContext db,
        Tamp.Findings.Application.Projects.ProjectStatusService status, CancellationToken ct)
    {
        var (_, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;
        // Two-step inside a transaction so we never end up with zero
        // defaults if the second update fails.
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var target = await db.RiskPolicies.FirstOrDefaultAsync(x => x.Id == id, ct);
        if (target is null) return Results.NotFound();
        var prior = await db.RiskPolicies.Where(p => p.IsDefault && p.Id != id).ToListAsync(ct);
        foreach (var p in prior) p.IsDefault = false;
        // The sparse-unique index on IsDefault is checked per statement, and EF
        // may order the two UPDATEs either way — clear the old default first in
        // its own round-trip (still inside the transaction).
        await db.SaveChangesAsync(ct);
        target.IsDefault = true;
        target.UpdatedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        status.EverythingChanged();   // TFND-304: every project on the default moves
        return Results.NoContent();
    }

    private static async Task<IResult> AssignClientAsync(Guid clientId, AssignPolicyRequest req, HttpContext ctx, FindingsDbContext db,
        Tamp.Findings.Application.Projects.ProjectStatusService status, CancellationToken ct)
    {
        var (_, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;
        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == clientId, ct);
        if (client is null) return Results.NotFound("client not found");
        if (req.PolicyId is { } pid)
        {
            var exists = await db.RiskPolicies.AnyAsync(p => p.Id == pid, ct);
            if (!exists) return Results.BadRequest("policy not found");
        }
        client.RiskPolicyId = req.PolicyId;
        await db.SaveChangesAsync(ct);
        status.ClientChanged(clientId);   // TFND-304
        return Results.NoContent();
    }

    private static async Task<IResult> AssignProjectAsync(Guid projectId, AssignPolicyRequest req, HttpContext ctx, FindingsDbContext db,
        Tamp.Findings.Application.Projects.ProjectStatusService status, CancellationToken ct)
    {
        var (_, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;
        var project = await db.Projects.FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Results.NotFound("project not found");
        if (req.PolicyId is { } pid)
        {
            var exists = await db.RiskPolicies.AnyAsync(p => p.Id == pid, ct);
            if (!exists) return Results.BadRequest("policy not found");
        }
        project.RiskPolicyId = req.PolicyId;
        await db.SaveChangesAsync(ct);
        await status.ProjectChangedAsync(projectId, ct);   // TFND-304
        status.PolicyRenamed(projectId);                   // and its trend, in the background
        return Results.NoContent();
    }

    private static async Task<IResult> GetProjectPolicyAndGatesAsync(
        Guid projectId, FindingsDbContext db, Tamp.Findings.Application.Risk.ScoringPolicyResolver scoring, CancellationToken ct)
    {
        var project = await db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId)
            .Select(p => new
            {
                p.Id, p.RiskPolicyId, p.GatesConfig,
                ClientRiskPolicyId = p.Client!.RiskPolicyId,
            })
            .FirstOrDefaultAsync(ct);
        if (project is null) return Results.NotFound();

        // Resolution: project > client > the client's template link > system default.
        var effective = await scoring.ResolveRowAsync(null, projectId, ct);
        if (effective is null) return Results.Conflict("no default risk policy exists");

        return Results.Ok(new ProjectPolicyAndGatesView(
            AssignedPolicyId: project.RiskPolicyId,
            EffectivePolicyId: effective.Id,
            EffectivePolicyName: effective.Name,
            EffectiveFromProject: project.RiskPolicyId is not null,
            EffectiveFromClient: project.RiskPolicyId is null && !effective.IsDefault,   // inherited from the client or its template
            Gates: project.GatesConfig ?? ProjectGatesDefaults.Empty()));
    }

    private static async Task<IResult> ForkProjectPolicyAsync(
        Guid projectId, HttpContext ctx, FindingsDbContext db, Tamp.Findings.Application.Risk.ScoringPolicyResolver scoring,
        Tamp.Findings.Application.Projects.ProjectStatusService status, CancellationToken ct)
    {
        var (user, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;

        var project = await db.Projects
            .Include(p => p.Client)
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Results.NotFound();

        // Resolve the current effective policy — same chain as the
        // scorer uses. Then clone it with a project-scoped name and
        // assign it back to the project.
        var source = await scoring.ResolveRowAsync(null, projectId, ct);
        if (source is null) return Results.Conflict("no default risk policy to fork from");

        // Round-trip through System.Text.Json so the clone owns its own
        // graph (avoids EF tracking the source's Config object twice).
        var configJson = JsonSerializer.Serialize(source.Config);
        var configClone = JsonSerializer.Deserialize<RiskPolicyConfig>(configJson)!;

        var name = $"{project.Client?.Name ?? "project"} / {project.Name} — custom";
        // If a policy with this name already exists (re-fork case), suffix
        // a short timestamp so we never collide on the unique index.
        if (await db.RiskPolicies.AnyAsync(p => p.Name == name, ct))
            name += $" {DateTime.UtcNow:HHmmss}";

        var fork = new RiskPolicy
        {
            Name = name,
            Description = $"Forked from \"{source.Name}\" for {project.Name}.",
            Config = configClone,
            CreatedByUserId = user!.Id,
        };
        db.RiskPolicies.Add(fork);
        project.RiskPolicyId = fork.Id;
        await db.SaveChangesAsync(ct);
        // TFND-304: a fork is a copy, so the verdict should not move — but the policy NAME does,
        // and the stored row (and the trend, which reads snapshots by policy name) carries it.
        await status.ProjectChangedAsync(projectId, ct);
        status.PolicyRenamed(projectId);

        return Results.Ok(new RiskPolicyFull(
            fork.Id, fork.Name, fork.Description, fork.IsDefault, fork.IsSeeded,
            fork.Config, fork.CreatedAt, fork.UpdatedAt));
    }

    private static async Task<IResult> UpdateProjectGatesAsync(
        Guid projectId, UpdateGatesRequest req, HttpContext ctx, FindingsDbContext db,
        PrincipalResolver principals, GateService gates, CancellationToken ct)
    {
        if (req.Gates is null || req.Gates.SchemaVersion < 1) return Results.BadRequest("gates invalid");

        // TFND-156: route through GateService — the audited, capability-gated
        // path the UI uses — instead of an Admin-only direct write. Editing a
        // gate needs EditGates (Admin or InfoSec) and is recorded as a Risk
        // decision, because loosening a gate is equivalent to fixing the finding
        // it caught.
        var (actor, scope, deny) = await EndpointActor.ForProjectAsync(ctx, db, principals, projectId, ct);
        if (deny is not null) return deny;

        var rows = GateEvaluator.WellKnownGateKeys.Select(key =>
        {
            req.Gates.Gates.TryGetValue(key, out var gc);
            return new GateRow(key, GateEvaluator.Label(key), GateEvaluator.Describe(key),
                gc?.Enabled ?? false, gc?.Threshold, GateService.TakesThreshold(key));
        }).ToList();

        var result = await gates.SaveAsync(actor!, scope, projectId, rows, req.Gates.EnforcementMode, ct);
        if (!result.Success)
            return result.WasDenied
                ? Results.Problem(result.Error, statusCode: StatusCodes.Status403Forbidden)
                : Results.BadRequest(result.Error);
        return Results.NoContent();
    }

    // Per-control disposition authoring (the admin "we own this / inherit / N-A" surface). Writes
    // project-layer ControlAssertions, one per control id, so a project can override the inherited
    // default — e.g. tamp-http claims SC-13 Owned where tamp-core inherits it. The rationale carries
    // the concrete justification (and, by convention, the code reference that backs it).
    private static async Task<IResult> SetProjectControlDispositionsAsync(
        Guid projectId, SetControlDispositionsRequest req, HttpContext ctx, FindingsDbContext db,
        Tamp.Findings.Application.Compliance.ControlDispositionQuery coverage,
        Tamp.Findings.Application.Compliance.ControlDowngradeService downgrades,
        Tamp.Findings.Application.Projects.ProjectStatusService status,
        CancellationToken ct)
    {
        var (_, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;
        if (req.Dispositions is null || req.Dispositions.Count == 0) return Results.BadRequest("no dispositions supplied");

        var project = await db.Projects.FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Results.NotFound("project not found");

        var layer = project.PolicyLayer ?? PolicyLayer.Empty();

        // Validate every disposition BEFORE writing any of them, so a bad one in the
        // middle of a batch does not leave half the batch applied.
        var proposed = new List<(string ControlId, ControlDispositionKind Kind)>();
        foreach (var d in req.Dispositions)
        {
            if (!Enum.TryParse<ControlDispositionKind>(d.Kind, ignoreCase: true, out var kind))
                return Results.BadRequest($"unknown disposition kind '{d.Kind}' (Gated | Inherited | NotApplicable)");
            if (d.ControlIds is null || d.ControlIds.Count == 0)
                return Results.BadRequest("each disposition needs at least one control id");
            if (kind is ControlDispositionKind.Inherited or ControlDispositionKind.NotApplicable
                && string.IsNullOrWhiteSpace(d.Justification))
                return Results.BadRequest($"{kind} requires a justification");
            if (kind is ControlDispositionKind.Inherited && string.IsNullOrWhiteSpace(d.InheritedFrom))
                return Results.BadRequest("Inherited requires inheritedFrom");

            foreach (var raw in d.ControlIds)
            {
                var cid = raw.Trim();
                if (cid.Length == 0) continue;
                proposed.Add((cid, kind));
            }
        }

        // A disposition that WEAKENS a stricter inherited default is refused here
        // (TFND-219). It used to be accepted, stored, and then silently lost the
        // harden-only merge: a 200 that changed nothing, with the coverage view still
        // showing the default and no indication anybody had decided otherwise. Refusing
        // and naming the conflict is honest; the downgrade endpoint below is the way to
        // actually get one, through a reviewer.
        var conflicts = await downgrades.ConflictsAsync(projectId, proposed, ct);
        if (conflicts.Count > 0)
        {
            return Results.Json(new DowngradeRefusedResult(
                "These dispositions are weaker than what a lower layer asserts, so the harden-only "
                + "merge would discard them. Request each one on "
                + $"POST /projects/{projectId}/control-dispositions/downgrades — it needs approval "
                + "from someone holding AcceptRisk.",
                [.. conflicts.Select(c => new DowngradeRefusal(
                    c.ControlId, c.Proposed.ToString(), c.Inherited.ToString(), c.InheritedSource))]),
                statusCode: StatusCodes.Status409Conflict);
        }

        foreach (var d in req.Dispositions)
        {
            Enum.TryParse<ControlDispositionKind>(d.Kind, ignoreCase: true, out var kind);
            foreach (var raw in d.ControlIds ?? [])
            {
                var cid = raw.Trim();
                if (cid.Length == 0) continue;
                // One project-layer assertion per control id: drop any prior project claim for it, then add.
                // Overrides is NOT set here and cannot be: an override is only ever written by
                // ControlDowngradeEffect on an approved request, which is what keeps the merge's
                // single exception to harden-only behind a second person.
                layer.Assertions.RemoveAll(a => a.ControlIds.Contains(cid));
                layer.Assertions.Add(new ControlAssertion
                {
                    Kind = kind,
                    ControlIds = [cid],
                    Gates = d.Gates?.ToList() ?? [],
                    Justification = string.IsNullOrWhiteSpace(d.Justification) ? null : d.Justification.Trim(),
                    InheritedFrom = string.IsNullOrWhiteSpace(d.InheritedFrom) ? null : d.InheritedFrom.Trim(),
                });
            }
        }

        project.PolicyLayer = layer;
        // jsonb POCO mutations aren't always change-tracked; force the update.
        db.Entry(project).Property(p => p.PolicyLayer).IsModified = true;
        await db.SaveChangesAsync(ct);
        await status.ProjectChangedAsync(projectId, ct);   // TFND-304: the no-unmapped meta-gate reads these

        var cov = await coverage.ForProjectAsync(projectId, null, ct);
        return Results.Ok(new ControlDispositionsResult(
            cov?.InScope ?? 0, cov?.Gated ?? 0, cov?.Inherited ?? 0, cov?.NotApplicable ?? 0, cov?.Unmapped ?? 0));
    }

    /// <summary>
    /// Ask for a downgrade (ADR 0015 §5, TFND-219).
    ///
    /// Admin-gated to REQUEST, matching who authors dispositions at all — but the
    /// decision needs AcceptRisk, which Admin does not hold, so an admin cannot
    /// complete their own loosening. ApprovalService refuses self-approval on top of
    /// that, so even an InfoSec officer who is also an admin has to find a second person.
    /// </summary>
    private static async Task<IResult> RequestControlDowngradeAsync(
        Guid projectId, RequestDowngradeRequest req, HttpContext ctx, FindingsDbContext db,
        PrincipalResolver principals,
        Tamp.Findings.Application.Compliance.ControlDowngradeService downgrades,
        CancellationToken ct)
    {
        var (_, deny) = await RequireAdminAsync(ctx, db, ct);
        if (deny is not null) return deny;

        if (!Enum.TryParse<ControlDispositionKind>(req.Kind, ignoreCase: true, out var kind))
            return Results.BadRequest($"unknown disposition kind '{req.Kind}' (Gated | Inherited | NotApplicable)");

        var project = await db.Projects.AsNoTracking()
            .Select(p => new { p.Id, p.ClientId })
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Results.NotFound("project not found");

        var (actor, scope, actorDeny) = await EndpointActor.ForProjectAsync(
            ctx, db, principals, projectId, ct);
        if (actorDeny is not null) return actorDeny;

        var result = await downgrades.RequestAsync(
            actor!, scope, projectId,
            new Tamp.Findings.Application.Compliance.DowngradeRequest(
                req.ControlId ?? "", kind, req.Justification ?? "", req.InheritedFrom),
            ct);

        if (result.WasDenied) return Results.Forbid();
        if (!result.Success) return Results.BadRequest(result.Error);

        return Results.Ok(new DowngradeRequestedResult(
            result.Value, req.ControlId!.Trim(), "pending InfoSec approval to downgrade"));
    }

    private static async Task<(User? user, IResult? deny)> RequireAdminAsync(HttpContext ctx, FindingsDbContext db, CancellationToken ct)
    {
        if (!Guid.TryParse(ctx.User.FindFirstValue(AuthExtensions.TampUserIdClaim), out var uid))
            return (null, Results.Unauthorized());
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == uid, ct);
        if (user is null || !user.IsApproved) return (null, Results.Unauthorized());
        if (!user.IsAdmin) return (user, Results.Forbid());
        return (user, null);
    }
}
