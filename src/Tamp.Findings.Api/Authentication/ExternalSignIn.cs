using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Setup;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Api.Authentication;

/// <summary>
/// What happens after ANY identity provider says who you are (TFND-111).
///
/// Extracted because GitHub OAuth and OIDC differ only in how they fetch a
/// profile. Everything after that — the first-run admin claim, the allowed
/// domain check, the MFA requirement, the approval gate, the claims that go
/// into the cookie — is one policy, and two copies of it would eventually be
/// two policies, with the difference discovered by whoever signed in through
/// the less-maintained one.
/// </summary>
internal static class ExternalSignIn
{
    /// <summary>
    /// A profile, normalised across providers.
    ///
    /// <paramref name="Subject"/> is the provider's stable identifier — a
    /// GitHub numeric id, an OIDC <c>sub</c>. Never the email: people change
    /// email addresses, and an account keyed on one silently becomes a
    /// different account when they do.
    /// </summary>
    internal sealed record Profile(
        string Scheme,
        string Subject,
        string Login,
        string DisplayName,
        string? Email,
        string? AvatarUrl,
        long? GitHubUserId,
        /// <summary>Whether the provider asserted a multi-factor authentication.</summary>
        bool MfaAsserted);

    /// <summary>
    /// The reason a sign-in was refused, or null when it succeeded.
    ///
    /// Returns a REASON rather than throwing, because every one of these ends
    /// as a message on the sign-in page and the caller has to redirect rather
    /// than 500.
    /// </summary>
    /// <param name="bootstrapAdminLogin">
    /// This identity matches the deployment's configured bootstrap admin login
    /// (TFND-254). An alternative credential for claiming the first seat, and
    /// nothing else — it is ignored once any user exists.
    ///
    /// Required rather than defaulted, because a security-relevant flag that
    /// defaults to a value is a flag a future caller forgets to think about.
    /// </param>
    internal static async Task<SignInOutcome> ResolveAsync(
        HttpContext http, Profile profile, string? presentedSetupToken,
        bool bootstrapAdminLogin, CancellationToken ct)
    {
        var db = http.RequestServices.GetRequiredService<FindingsDbContext>();
        var setup = http.RequestServices.GetRequiredService<SetupToken>();
        var admin = http.RequestServices.GetRequiredService<SystemAdminService>();

        var user = profile.GitHubUserId is { } githubId
            ? await db.Users.FirstOrDefaultAsync(u => u.GitHubUserId == githubId, ct)
            : await db.Users.FirstOrDefaultAsync(
                u => u.ExternalSubject == profile.Subject && u.ExternalScheme == profile.Scheme, ct);

        var settings = await admin.SettingsAsync(ct);

        // FIRST RUN: claiming the administrator seat (TFND-126).
        //
        // The bootstrap for the entire RBAC model. Without it a fresh
        // deployment has no admin, so nobody can approve anyone, grant a role
        // or create a client, and the only way in is editing the database by
        // hand.
        //
        // The check is "no users at all", not "no admins": once anyone exists
        // the instance is in use, and promoting the next arrival would be
        // privilege escalation dressed as convenience.
        var isUnclaimed = user is null && !await db.Users.AnyAsync(ct);

        // TWO credentials can claim the seat, and both are the operator's own
        // deliberate act (TFND-254).
        //
        // The setup token is the one-time secret printed at startup. The
        // bootstrap admin login is standing deployment config that names who
        // may claim it. Before TFND-254 only the token worked on a zero-user
        // instance: PromoteBootstrapAsync looked up a User row, found none, and
        // returned — so GITHUB_BOOTSTRAP_ADMIN_LOGIN did nothing on precisely
        // the instance an operator sets it for, while its name promised the
        // opposite.
        //
        // This does not widen first-run access, which is worth spelling out
        // because it looks as though it might. A GitHub login is public, so the
        // variable is not a secret — but claiming through it still requires
        // completing OAuth AS THAT ACCOUNT, which means proving control of that
        // identity. The trust is the setup token's: whoever controls the
        // deployment configuration decides who claims the seat. The only
        // difference is that the config says so in advance instead of the
        // operator pasting a token.
        var viaSetupToken = setup.Validate(presentedSetupToken);

        if (isUnclaimed && !viaSetupToken && !bootstrapAdminLogin)
        {
            // THE LOAD-BEARING BRANCH. Fail without creating anything.
            //
            // Writing a user row here — even an unapproved one — would consume
            // the "no users exist" condition and permanently break the
            // bootstrap, leaving an instance nobody can administer. That is the
            // difference between a setup token and a speed bump, so this
            // returns before the upsert rather than after.
            http.RequestServices.GetRequiredService<ILoggerFactory>()
                .CreateLogger("Tamp.Findings.Setup")
                .LogWarning(
                    "Rejected an admin claim for {Login} via {Scheme}: no setup token and this "
                    + "login is not the configured bootstrap admin. No account created.",
                    profile.Login, profile.Scheme);

            return SignInOutcome.Refused("setup_token");
        }

        // The allowed-domain policy gates REGISTRATION only. Removing a domain
        // must not lock out people who already have accounts and roles — that
        // is what suspending a user is for, and doing it as a side effect of a
        // policy edit would be an access change nobody recorded as one.
        if (user is null && !IdentityProviderService.MayRegister(profile.Email, settings.AllowedEmailDomains))
        {
            return SignInOutcome.Refused("domain_not_allowed");
        }

        // A login is unique on this instance, and it is what every audit row, approval and role
        // assignment names. Since TFND-308 two GitHub servers can sign people in, and the same login on
        // github.com and on an Enterprise Server — or an OIDC preferred_username — is not the same
        // person. A new identity whose login is already held is REFUSED, never attached to the existing
        // account: attaching would hand one person another's roles, and inserting would trip the unique
        // index and fail the callback with a 500.
        //
        // Deliberately the conservative answer: an Enterprise user whose login is already taken cannot
        // register. Qualifying the login (e.g. "scott@ghe.example.com") would let both in, but it changes
        // how a person is named everywhere a login is shown, which is a product decision, not a default.
        if (user is null && await db.Users.AnyAsync(u => u.Login == profile.Login, ct))
        {
            http.RequestServices.GetRequiredService<ILoggerFactory>()
                .CreateLogger("Tamp.Findings.Setup")
                .LogWarning(
                    "Refused a new account for {Login} via {Scheme}: that login already belongs to a "
                    + "different identity. No account created.",
                    profile.Login, profile.Scheme);
            return SignInOutcome.Refused("login_taken");
        }

        var isFirstUser = isUnclaimed;

        if (user is null)
        {
            user = new User
            {
                Login = profile.Login,
                DisplayName = profile.DisplayName,
                Email = profile.Email,
                GitHubUserId = profile.GitHubUserId,
                AvatarUrl = profile.AvatarUrl,
                ExternalScheme = profile.GitHubUserId is null ? profile.Scheme : null,
                ExternalSubject = profile.GitHubUserId is null ? profile.Subject : null,
                IsApproved = isFirstUser,
                IsAdmin = isFirstUser,
            };
            db.Users.Add(user);
        }
        else
        {
            // A rename upstream onto a login another account holds keeps the stored one rather than
            // failing the sign-in on the unique index.
            if (user.Login != profile.Login
                && !await db.Users.AnyAsync(u => u.Login == profile.Login && u.Id != user.Id, ct))
                user.Login = profile.Login;
            user.DisplayName = profile.DisplayName;
            user.Email = profile.Email ?? user.Email;
            user.AvatarUrl = profile.AvatarUrl ?? user.AvatarUrl;
        }

        user.LastLoginAt = DateTimeOffset.UtcNow;

        // TFND-140: the administrator seat being claimed is the single most
        // privileged, once-only event on the instance — and the root of the
        // access-control trust chain an assessor reads first. Record it in the
        // same transaction as the appointment, so a claimed seat can never exist
        // without its audit row. The appointee is the subject; there is no prior
        // principal to attribute it to (possession of the setup token is the
        // whole control), so it is a system-recorded event.
        if (isFirstUser)
        {
            var audit = http.RequestServices.GetRequiredService<Application.Auditing.AuditLog>();
            var remote = http.Connection.RemoteIpAddress?.ToString();
            audit.RecordSystem(
                Application.Auditing.AuditActions.AdminSeatClaimed,
                Domain.Values.AuditClass.Access,
                subjectId: user.Id, subjectKind: nameof(User),
                // Names the credential as well as the identity. "Who claimed
                // the seat" and "what let them" are different questions, and an
                // assessor reading the root of the trust chain will ask both.
                detail: $"{profile.Login} ({profile.DisplayName}) claimed the administrator seat "
                      + $"via {profile.Scheme} using "
                      + (viaSetupToken ? "the setup token" : "the configured bootstrap admin login")
                      + (remote is { Length: > 0 } ? $" from {remote}" : ""));
        }

        await db.SaveChangesAsync(ct);

        // The seat is claimed. Disarm immediately so the token stops working
        // and stops being printed on the next restart — a claim token that
        // outlives the claim is just a standing credential.
        if (isFirstUser) setup.Claim();

        if (!user.IsApproved) return SignInOutcome.Refused("not_approved");

        // MFA, checked AFTER the user is known because the requirement is per
        // ROLE and roles are on the row. A provider that cannot assert MFA can
        // never satisfy this — which is why the registry refuses to let one be
        // marked as requiring it, and why reaching here means the provider
        // could have asserted it and did not.
        if (await RequiresMfaAsync(db, user, settings.MfaRequiredRoles, ct) && !profile.MfaAsserted)
        {
            return SignInOutcome.Refused("mfa_required");
        }

        await http.RequestServices.GetRequiredService<IdentityProviderService>()
            .TouchAsync(profile.Scheme, ct);

        // Wipe the placeholder identity the handler built and replace it with
        // one we control — keeps the cookie minimal: no upstream access token,
        // no scattered provider-specific claims.
        var identity = new ClaimsIdentity(profile.Scheme);
        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()));
        identity.AddClaim(new Claim(ClaimTypes.Name, user.Login));
        identity.AddClaim(new Claim(AuthExtensions.TampUserIdClaim, user.Id.ToString()));
        identity.AddClaim(new Claim(AuthExtensions.TampIsAdminClaim, user.IsAdmin.ToString()));
        if (!string.IsNullOrEmpty(user.Email))
            identity.AddClaim(new Claim(ClaimTypes.Email, user.Email));

        return SignInOutcome.Allowed(new ClaimsPrincipal(identity));
    }

    /// <summary>
    /// Does this user hold a role that requires MFA?
    ///
    /// "Admin" is checked against the instance flag rather than a
    /// ProjectRoleAssignment, because it is not a ProjectRole — the same
    /// distinction the RBAC screen makes.
    /// </summary>
    private static async Task<bool> RequiresMfaAsync(
        FindingsDbContext db, User user, IReadOnlyCollection<string> required, CancellationToken ct)
    {
        if (required.Count == 0) return false;

        if (user.IsAdmin && required.Contains("Admin", StringComparer.OrdinalIgnoreCase)) return true;

        var roles = await db.ProjectRoleAssignments.AsNoTracking()
            .Where(a => a.UserId == user.Id)
            .Select(a => a.Role)
            .Distinct()
            .ToArrayAsync(ct);

        return roles.Any(r => required.Contains(r.ToString(), StringComparer.OrdinalIgnoreCase));
    }
}

/// <summary>
/// Whether the sign-in may proceed, and why not when it may not.
///
/// A record rather than an exception because every refusal ends as a message
/// on the sign-in page: the caller redirects, it does not 500.
/// </summary>
internal sealed record SignInOutcome(System.Security.Claims.ClaimsPrincipal? Principal, string? Reason)
{
    internal static SignInOutcome Allowed(System.Security.Claims.ClaimsPrincipal principal) =>
        new(principal, null);

    internal static SignInOutcome Refused(string reason) => new(null, reason);

    internal bool Ok => Principal is not null;
}
