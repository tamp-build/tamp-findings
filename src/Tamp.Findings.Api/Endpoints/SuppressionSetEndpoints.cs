using Tamp.Findings.Api.Authentication;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Suppressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Api.Endpoints;

/// <summary>One entry of a set over HTTP. Mirrors <see cref="SuppressionSetEntryDraft"/>.</summary>
public sealed record SuppressionSetEntryRequest(IReadOnlyList<string> RuleIds, string PathGlob, ScannerKind? Scanner = null);

/// <summary>Create or edit a suppression set. Mirrors <see cref="SuppressionSetDraft"/>; on an edit the entries replace the set's.</summary>
/// <param name="OwnerLogin">Blank = the caller.</param>
/// <param name="ReviewBy">When the set stops applying until re-confirmed. Null = no review date.</param>
public sealed record SuppressionSetRequest(
    string Name, string Justification, string? OwnerLogin, DateTimeOffset? ReviewBy,
    IReadOnlyList<SuppressionSetEntryRequest> Entries)
{
    public SuppressionSetDraft ToDraft() => new(Name, Justification, OwnerLogin, ReviewBy,
        (Entries ?? []).Select(e => new SuppressionSetEntryDraft(e.RuleIds ?? [], e.PathGlob, e.Scanner)).ToList());
}

/// <param name="ReviewBy">The next review date; must be in the future.</param>
/// <param name="Note">Optional — what was checked, for the audit entry.</param>
public sealed record SuppressionSetReconfirmRequest(DateTimeOffset ReviewBy, string? Note = null);

/// <summary>Attach a set. Give <paramref name="ProjectId"/> for one project, or only <paramref name="ClientId"/> for every project of a client.</summary>
public sealed record SuppressionSetAttachRequest(Guid? ClientId, Guid? ProjectId, string Reason);

// Suppression sets over HTTP (TFND-314, ADR 0021). Every write goes through SuppressionSetService,
// the audited path the System > Suppression sets panel and the settings screens use, which resolves
// the cookie user against the database at the right scope itself: instance administrator for the
// library, AuthorSuppression at the client or project for an attachment. Nothing the caller sends —
// a header, a role, a client id next to a project id — can widen that.
//
// Mapped on the visibility-filtered group: an id the caller cannot see is a 404.
public static class SuppressionSetEndpoints
{
    public static IEndpointRouteBuilder MapSuppressionSets(this IEndpointRouteBuilder app)
    {
        app.MapGet("/suppression-sets", ListAsync)
           .WithName("ListSuppressionSets")
           .WithSummary("The suppression-set library: every set, its owner, review date and how many entries and live attachments it has.");
        app.MapGet("/suppression-sets/{setId:guid}", GetAsync)
           .WithName("GetSuppressionSet")
           .WithSummary("One set: its entries, and the attachments the caller can see with how many findings it covers per project.");
        app.MapPost("/suppression-sets", CreateAsync)
           .WithName("CreateSuppressionSet")
           .WithSummary("Create a set. Instance administrators only; audited as Risk.");
        app.MapPut("/suppression-sets/{setId:guid}", UpdateAsync)
           .WithName("UpdateSuppressionSet")
           .WithSummary("Edit a set (the entries replace its entries). Instance administrators only; audited as Risk, naming every client and project it reaches; applied to existing findings at once.");
        app.MapPost("/suppression-sets/{setId:guid}/reconfirm", ReconfirmAsync)
           .WithName("ReconfirmSuppressionSet")
           .WithSummary("Re-confirm a set and move its review date forward. Instance administrators only; audited as Risk.");
        app.MapPost("/suppression-sets/{setId:guid}/attachments", AttachAsync)
           .WithName("AttachSuppressionSet")
           .WithSummary("Attach a set to a project, or to every project of a client. Requires AuthorSuppression at that scope; audited as Risk; applied to existing findings at once.");
        app.MapDelete("/suppression-sets/attachments/{attachmentId:guid}", DetachAsync)
           .WithName("DetachSuppressionSet")
           .WithSummary("Detach a set. Requires AuthorSuppression at the attachment's scope; audited as Risk; what it covered reopens at once.");
        app.MapGet("/suppression-sets/attached", AttachedAsync)
           .WithName("ListAttachedSuppressionSets")
           .WithSummary("The sets attached to a project (its own and its client's), given projectId, or under a client, given clientId.");
        return app;
    }

    private static async Task<IResult> ListAsync(SuppressionSetService sets, CancellationToken ct) =>
        Results.Ok(await sets.ListAsync(ct));

    private static async Task<IResult> GetAsync(Guid setId, HttpContext ctx, SuppressionSetService sets, CancellationToken ct)
    {
        var detail = await sets.GetAsync(setId, VisibilityFilter.Current(ctx), ct);
        return detail is null ? Results.NotFound() : Results.Ok(detail);
    }

    private static async Task<IResult> CreateAsync(SuppressionSetRequest req, HttpContext ctx, SuppressionSetService sets, CancellationToken ct)
    {
        if (SuppressionAuthorization.UserIdFrom(ctx.User) is not { } uid) return Results.Unauthorized();
        if (req is null) return Results.BadRequest("A suppression set body is required.");
        var result = await sets.SaveAsync(uid, null, req.ToDraft(), ct);
        return result.Success ? Results.Created($"/suppression-sets/{result.Value}", new { id = result.Value }) : Fail(result);
    }

    private static async Task<IResult> UpdateAsync(Guid setId, SuppressionSetRequest req, HttpContext ctx, SuppressionSetService sets, CancellationToken ct)
    {
        if (SuppressionAuthorization.UserIdFrom(ctx.User) is not { } uid) return Results.Unauthorized();
        if (req is null) return Results.BadRequest("A suppression set body is required.");
        var result = await sets.SaveAsync(uid, setId, req.ToDraft(), ct);
        return result.Success ? Results.Ok(new { id = result.Value }) : Fail(result);
    }

    private static async Task<IResult> ReconfirmAsync(Guid setId, SuppressionSetReconfirmRequest req, HttpContext ctx, SuppressionSetService sets, CancellationToken ct)
    {
        if (SuppressionAuthorization.UserIdFrom(ctx.User) is not { } uid) return Results.Unauthorized();
        if (req is null) return Results.BadRequest("reviewBy is required.");
        var result = await sets.ReconfirmAsync(uid, setId, req.ReviewBy, req.Note, ct);
        return result.Success ? Results.Ok(new { id = result.Value }) : Fail(result);
    }

    private static async Task<IResult> AttachAsync(Guid setId, SuppressionSetAttachRequest req, HttpContext ctx, SuppressionSetService sets, CancellationToken ct)
    {
        if (SuppressionAuthorization.UserIdFrom(ctx.User) is not { } uid) return Results.Unauthorized();
        if (req is null) return Results.BadRequest("An attachment body is required.");
        var result = await sets.AttachAsync(uid, setId, req.ClientId, req.ProjectId, req.Reason ?? "", ct);
        return result.Success ? Results.Created($"/suppression-sets/{setId}", new { id = result.Value }) : Fail(result);
    }

    private static async Task<IResult> DetachAsync(Guid attachmentId, HttpContext ctx, SuppressionSetService sets, CancellationToken ct, string? reason = null)
    {
        if (SuppressionAuthorization.UserIdFrom(ctx.User) is not { } uid) return Results.Unauthorized();
        var result = await sets.DetachAsync(uid, attachmentId, reason, ct);
        return result.Success ? (result.Value ? Results.NoContent() : Results.NotFound()) : Fail(result);
    }

    private static async Task<IResult> AttachedAsync(SuppressionSetService sets, CancellationToken ct, Guid? clientId = null, Guid? projectId = null)
    {
        if (projectId is { } pid)
        {
            // The project's own client, from the database — the visibility filter has already
            // checked the project is the caller's to see.
            var scope = await sets.ClientOfAsync(pid, ct);
            return scope is { } cid ? Results.Ok(await sets.AttachmentsAtAsync(cid, pid, ct)) : Results.NotFound();
        }
        if (clientId is { } c) return Results.Ok(await sets.AttachmentsAtAsync(c, null, ct));
        return Results.BadRequest("Give projectId or clientId.");
    }

    private static IResult Fail<T>(Result<T> result) =>
        result.WasDenied
            ? Results.Problem(result.Error, statusCode: StatusCodes.Status403Forbidden)
            : Results.BadRequest(result.Error);
}
