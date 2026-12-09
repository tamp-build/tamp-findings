using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;

namespace Tamp.Findings.Web.Security;

/// <summary>
/// <see cref="CurrentUser"/>'s questions, bound to one DI scope (TFND-286). Get one from
/// <see cref="CurrentUser.InAsync"/>. Same answers, including "nobody signed in" meaning
/// nothing visible and no principal — it only changes WHICH DbContext asks.
/// </summary>
public sealed class ScopedUser(Guid? userId, IServiceProvider scope)
{
    public Task<VisibleSet> VisibleAsync(CancellationToken ct = default) =>
        userId is { } id
            ? scope.GetRequiredService<VisibilityScope>().ForAsync(id, ct)
            : Task.FromResult(VisibleSet.Nothing);

    public async Task<Principal?> AtAsync(ScopeTarget target, CancellationToken ct = default) =>
        userId is { } id ? await scope.GetRequiredService<PrincipalResolver>().ResolveAsync(id, target, ct) : null;

    public async Task<AuthorizationDecision> CanAsync(
        Capability capability, ScopeTarget target, CancellationToken ct = default) =>
        await AtAsync(target, ct) is { } principal
            ? scope.GetRequiredService<CapabilityEvaluator>().Evaluate(principal, capability)
            : AuthorizationDecision.Deny(CurrentUser.NotSignedIn);
}
