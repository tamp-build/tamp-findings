using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Tamp.Findings.Application.Authorization;

namespace Tamp.Findings.Web.Security;

/// <summary>
/// The signed-in user, resolved to a <see cref="Principal"/> at a given scope.
///
/// Every screen from here on needs this: the design disables a gated action and
/// says why rather than hiding it, so a component has to know both whether the
/// reader may act AND the reason if not.
///
/// Deliberately thin. It reads the user id from the authentication state and
/// hands off to <see cref="PrincipalResolver"/>, which loads the assignments
/// and applies scope resolution. Nothing here decides access — that decision
/// lives in Application (ADR 0002), and duplicating even part of it in the UI
/// is how the two drift.
/// </summary>
public sealed class CurrentUser
{
    private readonly AuthenticationStateProvider _auth;
    private readonly PrincipalResolver _resolver;
    private readonly CapabilityEvaluator _capabilities;
    private readonly VisibilityScope _visibility;

    public CurrentUser(
        AuthenticationStateProvider auth,
        PrincipalResolver resolver,
        CapabilityEvaluator capabilities,
        VisibilityScope visibility)
    {
        _auth = auth;
        _resolver = resolver;
        _capabilities = capabilities;
        _visibility = visibility;
    }

    /// <summary>
    /// What the signed-in user may READ (TFND-133 / F2.3).
    ///
    /// Distinct from <see cref="AtAsync"/>, which answers what they may DO at
    /// one place. Every screen that lists or resolves entities needs this one,
    /// and it returns <see cref="VisibleSet.Nothing"/> for an anonymous or
    /// unapproved caller rather than throwing — so a page renders an empty
    /// result instead of an error, and "signed out" and "granted nothing" look
    /// the same from outside, which is the intent.
    /// </summary>
    public async Task<VisibleSet> VisibleAsync(CancellationToken ct = default)
    {
        var state = await _auth.GetAuthenticationStateAsync();
        var claims = state.User;

        if (claims.Identity?.IsAuthenticated != true) return VisibleSet.Nothing;

        var raw = claims.FindFirstValue(TampUserIdClaim);
        if (!Guid.TryParse(raw, out var userId)) return VisibleSet.Nothing;

        return await _visibility.ForAsync(userId, ct);
    }

    /// <summary>
    /// Resolve at a scope. Returns null when nobody is signed in, or when the
    /// user is not approved — both mean "no principal", and neither should
    /// silently become a Viewer.
    /// </summary>
    public async Task<Principal?> AtAsync(ScopeTarget target, CancellationToken ct = default)
    {
        var state = await _auth.GetAuthenticationStateAsync();
        var claims = state.User;

        if (claims.Identity?.IsAuthenticated != true) return null;

        var raw = claims.FindFirstValue(TampUserIdClaim);
        if (!Guid.TryParse(raw, out var userId)) return null;

        return await _resolver.ResolveAsync(userId, target, ct);
    }

    /// <summary>
    /// Can the signed-in user do this here, and if not, why not.
    ///
    /// Returns a denial rather than throwing when nobody is signed in, so a
    /// component can render a disabled control with an explanation instead of
    /// having to branch on authentication separately.
    /// </summary>
    public async Task<AuthorizationDecision> CanAsync(
        Capability capability, ScopeTarget target, CancellationToken ct = default)
    {
        var principal = await AtAsync(target, ct);
        return principal is null
            ? AuthorizationDecision.Deny(NotSignedIn)
            : _capabilities.Evaluate(principal, capability);
    }

    internal const string NotSignedIn = "You are not signed in, or your account is awaiting approval.";

    /// <summary>
    /// The same questions, answered against ANOTHER scope's services (TFND-286).
    ///
    /// For a component that runs its DB work in a scope of its own: the user id comes from the
    /// claim here on the circuit (no DB), and every lookup after that runs on the given scope's
    /// DbContext. Resolving CurrentUser itself in that scope would not work — its
    /// AuthenticationStateProvider would be a fresh one the circuit never signed in.
    /// </summary>
    public async Task<ScopedUser> InAsync(IServiceProvider scope) => new(await UserIdAsync(), scope);

    /// <summary>
    /// The signed-in user's id from the claim only — NO database call.
    ///
    /// For a component that must do its data work in its OWN DI scope to avoid
    /// racing the circuit-shared DbContext: it reads the id here (cheap, no DB)
    /// and then resolves the principal against its own scope's context. Returns
    /// null for an anonymous caller.
    /// </summary>
    public async Task<Guid?> UserIdAsync()
    {
        var state = await _auth.GetAuthenticationStateAsync();
        var claims = state.User;
        if (claims.Identity?.IsAuthenticated != true) return null;
        return Guid.TryParse(claims.FindFirstValue(TampUserIdClaim), out var id) ? id : null;
    }

    // Duplicated from AuthExtensions rather than referenced: Web must not
    // depend on Api (ADR 0002). The claim type is a wire contract between the
    // two, and a test asserts they still agree.
    public const string TampUserIdClaim = "urn:tamp.findings:userId";
}
