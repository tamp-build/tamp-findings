using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.SourceHosts;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Api.Endpoints;

/// <summary>Add or edit a source host over HTTP (TFND-307). Mirrors <see cref="SourceHostDraft"/>.</summary>
/// <param name="RunnerRoots">Null on a new host = the kind's defaults; null on an edit = unchanged.</param>
/// <param name="ApiBaseUrl">TFND-308. Null on an edit = unchanged; blank = the kind's default.</param>
/// <param name="StatusEnabled">TFND-308: publish checks (TFND-309: or commit statuses) to this host. Null on an edit = unchanged.</param>
/// <param name="StatusName">TFND-308: the check's name on the commit. Null on an edit = unchanged.</param>
/// <param name="GitHubAppId">TFND-308, GitHub kinds. Null = unchanged; blank clears it.</param>
/// <param name="GitHubAppPrivateKey">
/// TFND-308, GitHub kinds: the App's PEM, encrypted before it is stored. Write-only: no response, here
/// or anywhere, ever carries it back. Null or blank keeps the stored key.
/// </param>
/// <param name="StatusToken">
/// TFND-309, Forgejo / GitLab / Azure DevOps / Bitbucket Data Center hosts: the access token commit statuses
/// are posted with, encrypted before it is stored. Write-only like the App key: a row only says
/// <c>hasStatusToken</c>. Null or blank keeps the stored token.
/// </param>
/// <param name="ClearStatusToken">TFND-309: remove the stored status token.</param>
public sealed record SourceHostRequest(
    string Name, SourceHostKind Kind, string WebBaseUrl, bool Enabled = true,
    IReadOnlyList<string>? RunnerRoots = null,
    string? FileTemplate = null, string? CommitTemplate = null, string? CompareTemplate = null,
    string? ApiBaseUrl = null, bool? StatusEnabled = null, string? StatusName = null,
    string? GitHubAppId = null, string? GitHubAppPrivateKey = null,
    string? StatusToken = null, bool ClearStatusToken = false)
{
    public SourceHostDraft ToDraft() =>
        new(Name, Kind, WebBaseUrl, Enabled, RunnerRoots, FileTemplate, CommitTemplate, CompareTemplate,
            ApiBaseUrl, StatusEnabled, StatusName, GitHubAppId, GitHubAppPrivateKey, StatusToken, ClearStatusToken);
}

// The source-host registry over HTTP (TFND-307, ADR 0020), for scripts that keep an instance's hosts as
// code. Instance-level, so every operation resolves the cookie user at INSTANCE scope and goes through
// SourceHostService — the audited, capability-gated path the System > Source hosts panel uses — so the
// AssignRoles check, the built-in github.com rules and the Access-class audit apply however the request
// arrives. Listing is admin-only too: the list is the instance's outbound allowlist, which says where its
// code lives.
public static class SourceHostEndpoints
{
    public static IEndpointRouteBuilder MapSourceHosts(this IEndpointRouteBuilder app)
    {
        app.MapGet("/source-hosts", ListAsync)
           .WithName("ListSourceHosts")
           .WithSummary("List the registered source hosts and how many projects link to each. Requires an instance administrator.");
        app.MapPost("/source-hosts", CreateAsync)
           .WithName("CreateSourceHost")
           .WithSummary("Register a source host. Requires an instance administrator; audited as Access.");
        app.MapPut("/source-hosts/{id:guid}", UpdateAsync)
           .WithName("UpdateSourceHost")
           .WithSummary("Edit a source host. github.com's name, kind and address are fixed. Requires an instance administrator; audited as Access.");
        app.MapDelete("/source-hosts/{id:guid}", DeleteAsync)
           .WithName("DeleteSourceHost")
           .WithSummary("Delete a source host no project links to. github.com cannot be deleted. Requires an instance administrator; audited as Access.");
        return app;
    }

    private static async Task<IResult> ListAsync(
        HttpContext ctx, FindingsDbContext db, PrincipalResolver principals, CapabilityEvaluator capabilities,
        SourceHostService hosts, CancellationToken ct)
    {
        var (_, deny) = await AdminAsync(ctx, db, principals, capabilities, ct);
        if (deny is not null) return deny;
        return Results.Ok(await hosts.ListAsync(ct));
    }

    private static async Task<IResult> CreateAsync(
        SourceHostRequest req, HttpContext ctx, FindingsDbContext db, PrincipalResolver principals,
        CapabilityEvaluator capabilities, SourceHostService hosts, CancellationToken ct)
    {
        var (actor, deny) = await AdminAsync(ctx, db, principals, capabilities, ct);
        if (deny is not null) return deny;
        return await SaveAsync(hosts, actor!, null, req, ct);
    }

    private static async Task<IResult> UpdateAsync(
        Guid id, SourceHostRequest req, HttpContext ctx, FindingsDbContext db, PrincipalResolver principals,
        CapabilityEvaluator capabilities, SourceHostService hosts, CancellationToken ct)
    {
        var (actor, deny) = await AdminAsync(ctx, db, principals, capabilities, ct);
        if (deny is not null) return deny;
        return await SaveAsync(hosts, actor!, id, req, ct);
    }

    private static async Task<IResult> DeleteAsync(
        Guid id, HttpContext ctx, FindingsDbContext db, PrincipalResolver principals,
        CapabilityEvaluator capabilities, SourceHostService hosts, CancellationToken ct)
    {
        var (actor, deny) = await AdminAsync(ctx, db, principals, capabilities, ct);
        if (deny is not null) return deny;
        var result = await hosts.DeleteAsync(actor!, id, ct);
        return result.Success
            ? (result.Value ? Results.NoContent() : Results.NotFound())
            : result.WasDenied
                ? Results.Problem(result.Error, statusCode: StatusCodes.Status403Forbidden)
                : Results.BadRequest(result.Error);
    }

    private static async Task<IResult> SaveAsync(
        SourceHostService hosts, Principal actor, Guid? id, SourceHostRequest req, CancellationToken ct)
    {
        if (req is null) return Results.BadRequest("A source host body is required.");
        var result = await hosts.SaveAsync(actor, id, req.ToDraft(), ct);
        if (!result.Success)
            return result.WasDenied
                ? Results.Problem(result.Error, statusCode: StatusCodes.Status403Forbidden)
                : Results.BadRequest(result.Error);
        var row = (await hosts.ListAsync(ct)).Single(h => h.Id == result.Value);
        return id is null ? Results.Created($"/source-hosts/{row.Id}", row) : Results.Ok(row);
    }

    // The cookie user at instance scope, refused unless an instance administrator. The service checks
    // again; this is what keeps the LIST endpoint (which has no service-side check) admin-only.
    private static async Task<(Principal? Actor, IResult? Deny)> AdminAsync(
        HttpContext ctx, FindingsDbContext db, PrincipalResolver principals, CapabilityEvaluator capabilities,
        CancellationToken ct)
    {
        var (actor, _, deny) = await EndpointActor.ForScopeAsync(ctx, db, principals, null, null, ct);
        if (deny is not null) return (null, deny);
        var decision = capabilities.Evaluate(actor!, Capability.AssignRoles);
        return decision.Allowed
            ? (actor, null)
            : (null, Results.Problem(decision.Reason, statusCode: StatusCodes.Status403Forbidden));
    }
}
