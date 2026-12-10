using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Api.Authentication;

public static class AuthExtensions
{
    // Cookie scheme name. Default would also work; pinning a constant keeps
    // [Authorize(AuthenticationSchemes = ...)] readable.
    public const string CookieScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    public const string GitHubScheme = "GitHub";

    /// <summary>
    /// GitHub OAuth credentials were supplied but look like an unedited
    /// template, so the provider was left unregistered (TFND-255).
    ///
    /// Read by the startup warning in <c>Program.cs</c>. A static rather than
    /// an injected option because the decision is made during service
    /// registration, before there is a logger to tell.
    /// </summary>
    public static bool GitHubCredentialsLookTemplated { get; private set; }

    /// <summary>
    /// Does this value look like something nobody edited?
    ///
    /// Deliberately a shape check and not a validity check: a client id can
    /// only really be validated by GitHub, and pretending otherwise would trade
    /// one silent failure for another. This catches what ships in example env
    /// files, which is what the reporting operator actually hit.
    /// </summary>
    private static bool LooksLikePlaceholder(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;   // empty is its own case

        // Angle brackets cover <your-client-id> and friends; the words cover
        // the rest of what templates say.
        if (value.Contains('<') || value.Contains('>')) return true;

        string[] tells =
        [
            "placeholder", "changeme", "change-me", "change_me", "your-", "your_",
            "yourclientid", "yoursecret", "pending", "todo", "example", "xxxx",
            "replace-me", "replace_me", "dummy", "notset", "not-set",
        ];

        return tells.Any(t => value.Contains(t, StringComparison.OrdinalIgnoreCase));
    }

    // Claim names for fields we stash on the principal beyond the standard
    // ClaimTypes set. Used by /auth/me and any future authorization handlers.
    public const string TampUserIdClaim = "urn:tamp.findings:userId";

    /// <summary>
    /// Key the setup token travels under in the authentication properties.
    ///
    /// It has to survive the OAuth round trip because with OAuth the visitor is
    /// already authenticated by the time the callback runs — asking for the
    /// token afterwards would mean either stashing an identity we have decided
    /// not to trust yet, or creating the very row we are trying not to create.
    /// </summary>
    public const string SetupTokenItem = "tamp.setupToken";
    public const string TampIsAdminClaim = "urn:tamp.findings:isAdmin";

    /// <summary>
    /// Why the sign-in was refused, carried on the authentication properties
    /// from the point of decision to the point the cookie would be written.
    /// </summary>
    private const string RefusedItem = "tamp.signin.refused";

    public static IServiceCollection AddTampFindingsAuth(this IServiceCollection services, IConfiguration config)
    {
        // Config layering:
        //   appsettings -> "GitHub:ClientId" etc.
        //   env var fallback -> GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET /
        //                       GITHUB_BOOTSTRAP_ADMIN_LOGIN
        // Reading the env vars explicitly so we can fail loud if the OAuth
        // app credentials are missing — silent empty strings produce a
        // useless "bad_verification_code" round-trip from GitHub.
        var clientId = config["GitHub:ClientId"]
            ?? Environment.GetEnvironmentVariable("GITHUB_CLIENT_ID")
            ?? "";
        var clientSecret = config["GitHub:ClientSecret"]
            ?? Environment.GetEnvironmentVariable("GITHUB_CLIENT_SECRET")
            ?? "";

        // Only register the GitHub OAuth handler if creds are actually
        // present. Without this guard, an empty ClientId triggers
        // OAuthOptions.Validate() to throw on EVERY request — even
        // /health, which is AllowAnonymous — because UseAuthentication
        // initializes all registered schemes per-request. Test hosts and
        // misconfigured deployments would 500 on every probe.
        //
        // Cookie scheme is always registered (login session storage
        // doesn't depend on which IdP is wired); only the GitHub
        // challenge endpoint becomes inactive without creds. The
        // /auth/login/github endpoint will return a clear 500
        // "scheme not registered" if hit, which is the right signal
        // for a misconfigured deployment.
        // A placeholder is not a credential (TFND-255).
        //
        // The emptiness check below was the whole guard, and a templated value
        // slips straight through it: non-empty, so the handler registers, so the
        // app builds a well-formed authorize URL that GitHub answers with a bare
        // 404. The operator sees GitHub's 404 page and gets no hint that the
        // client id is the problem — and templated env files ship with
        // placeholders, so this is the common misconfiguration rather than an
        // exotic one.
        //
        // Treating a placeholder as "not configured" makes it behave like the
        // empty case all the way through: the scheme is not registered, so
        // SignInOptions does not offer a GitHub button, so the dead end never
        // gets presented. The value cannot be truly validated without
        // exchanging a code with GitHub, so this catches the common shape and
        // the log below makes the rest diagnosable.
        var placeholderId = LooksLikePlaceholder(clientId);
        var placeholderSecret = LooksLikePlaceholder(clientSecret);

        var hasGithubOAuth = !string.IsNullOrWhiteSpace(clientId) && !string.IsNullOrWhiteSpace(clientSecret)
            && !placeholderId && !placeholderSecret;

        // Surfaced for the startup warning in Program.cs — "set but unusable"
        // is a different operator problem from "not set", and only the first one
        // deserves a shout.
        GitHubCredentialsLookTemplated = placeholderId || placeholderSecret;

        var authBuilder = services
            .AddAuthentication(o =>
            {
                // Both default to the cookie scheme so unauthenticated hits
                // to gated endpoints return 401 (via OnRedirectToLogin
                // below). GitHub is invoked only by the explicit challenge
                // in /auth/login/github — wiring it as the default would
                // bounce SPA fetches to github.com on expired cookies.
                o.DefaultScheme = CookieScheme;
                o.DefaultChallengeScheme = CookieScheme;
            })
            .AddCookie(CookieScheme, o =>
            {
                o.Cookie.Name = "tamp.findings.auth";
                o.Cookie.HttpOnly = true;
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                o.ExpireTimeSpan = TimeSpan.FromDays(7);
                o.SlidingExpiration = true;
                // SPA expects 401 from /auth/me when anon; without this the
                // cookie middleware would 302 to /Account/Login.
                o.Events.OnRedirectToLogin = ctx =>
                {
                    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return Task.CompletedTask;
                };
                o.Events.OnRedirectToAccessDenied = ctx =>
                {
                    ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return Task.CompletedTask;
                };
            });

        if (hasGithubOAuth) authBuilder.AddOAuth(GitHubScheme, o =>
            {
                // Sign-in lands in the cookie scheme — the OAuth handler is
                // only used for the challenge round-trip, never as a session.
                o.SignInScheme = CookieScheme;
                o.ClientId = clientId;
                o.ClientSecret = clientSecret;
                o.CallbackPath = "/auth/github/callback";
                // The env-configured provider is github.com, always. An Enterprise
                // Server signs in through a registry provider (TFND-308).
                o.AuthorizationEndpoint = GitHubServer.GitHubCom.AuthorizationEndpoint;
                o.TokenEndpoint = GitHubServer.GitHubCom.TokenEndpoint;
                o.UserInformationEndpoint = GitHubServer.GitHubCom.UserEndpoint;
                o.Scope.Add("read:user");
                o.Scope.Add("user:email");
                o.SaveTokens = false;
                o.Events = new OAuthEvents
                {
                    OnCreatingTicket = HandleGitHubTicket,
                    // Same handler as the OIDC path. This used to be an
                    // inline copy that redirected to "/" — written for the
                    // React SPA, whose SignInView read ?error= off the root.
                    // TFND-128 retired that SPA and the handler outlived it,
                    // so a refused GitHub sign-in landed on the application
                    // root instead of the sign-in page.
                    //
                    // It also collapsed everything except not_approved into
                    // "remote_failure", so a rejected setup token — the one
                    // case where the reader most needs to be told what
                    // happened, because they are holding the right token and
                    // being refused — arrived as a generic failure.
                    OnRemoteFailure = HandleRemoteFailure,
                    OnTicketReceived = HandleTicketReceived,
                };
            });

        services.AddAuthorization(o =>
        {
            // Default: every endpoint that doesn't explicitly opt out via
            // .AllowAnonymous() requires an approved, signed-in user. This
            // closes the gate on every SPA query route without having to
            // tag each one individually. /health, /version, /openapi, /auth,
            // and /ingest/* opt out (see Program.cs).
            o.FallbackPolicy = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .Build();
        });

        return services;
    }

    // ------------------------------------------------------------------
    // Provider ticket handlers
    // ------------------------------------------------------------------
    //
    // Each of these does ONE thing: turn a provider's response into a
    // normalised Profile. Everything after that — the first-run admin claim,
    // the allowed-domain check, the MFA requirement, the approval gate, the
    // claims that go into the cookie — is ExternalSignIn's, because it is one
    // policy and two copies of it would eventually be two policies.

    /// <summary>
    /// GitHub's OAuth profile. Internal so the database-registered scheme
    /// (TFND-111) can reuse it rather than owning a second copy.
    /// </summary>
    internal static async Task HandleGitHubTicket(OAuthCreatingTicketContext ctx)
    {
        // TFND-308: which GitHub server this sign-in came from. A registry provider may name a GitHub
        // Enterprise Server; the env-configured scheme is never in the store, so it is github.com.
        var server = ctx.HttpContext.RequestServices.GetService<DynamicProviderStore>()
            ?.For(ctx.Scheme.Name)?.GitHub ?? GitHubServer.GitHubCom;

        using var req = new HttpRequestMessage(HttpMethod.Get, ctx.Options.UserInformationEndpoint);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ctx.AccessToken);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        // GitHub rejects requests without a UA — its docs ask for the app name.
        req.Headers.UserAgent.ParseAdd("tamp.findings");
        using var resp = await ctx.Backchannel.SendAsync(req, ctx.HttpContext.RequestAborted);
        resp.EnsureSuccessStatusCode();

        using var stream = await resp.Content.ReadAsStreamAsync(ctx.HttpContext.RequestAborted);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ctx.HttpContext.RequestAborted);
        var root = doc.RootElement;

        var githubId = root.GetProperty("id").GetInt64();
        var login = root.GetProperty("login").GetString() ?? throw new InvalidOperationException("github login missing");
        var displayName = root.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String
            ? nameEl.GetString()! : login;
        var email = root.TryGetProperty("email", out var emailEl) && emailEl.ValueKind == JsonValueKind.String
            ? emailEl.GetString() : null;
        var avatar = root.TryGetProperty("avatar_url", out var avatarEl) && avatarEl.ValueKind == JsonValueKind.String
            ? avatarEl.GetString() : null;

        // GitHub omits a private primary email from /user. The user:email scope
        // lets us pull it from /user/emails — pick the verified primary. Fall
        // through silently if the call fails; email is optional and the user is
        // already identified by their GitHub id.
        if (string.IsNullOrEmpty(email))
        {
            using var emailReq = new HttpRequestMessage(HttpMethod.Get, server.UserEmailsEndpoint);
            emailReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ctx.AccessToken);
            emailReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            emailReq.Headers.UserAgent.ParseAdd("tamp.findings");
            using var emailResp = await ctx.Backchannel.SendAsync(emailReq, ctx.HttpContext.RequestAborted);
            if (emailResp.IsSuccessStatusCode)
            {
                using var emailStream = await emailResp.Content.ReadAsStreamAsync(ctx.HttpContext.RequestAborted);
                using var emailDoc = await JsonDocument.ParseAsync(emailStream, cancellationToken: ctx.HttpContext.RequestAborted);
                foreach (var e in emailDoc.RootElement.EnumerateArray())
                {
                    var primary = e.TryGetProperty("primary", out var p) && p.GetBoolean();
                    var verified = e.TryGetProperty("verified", out var v) && v.GetBoolean();
                    if (primary && verified && e.TryGetProperty("email", out var addr) && addr.ValueKind == JsonValueKind.String)
                    {
                        email = addr.GetString();
                        break;
                    }
                }
            }
        }

        // The bootstrap login env var predates the registry and stays: it is
        // the recovery path for "the admin signed in before the variable was
        // set", and removing it would leave that instance unrecoverable.
        var bootstrapLogin = ctx.HttpContext.RequestServices.GetRequiredService<IConfiguration>()["GitHub:BootstrapAdminLogin"]
            ?? Environment.GetEnvironmentVariable("GITHUB_BOOTSTRAP_ADMIN_LOGIN");

        // It names a github.com login. The same login on an Enterprise Server is somebody else's — a
        // login is not even unique ACROSS servers — so it never matches there (TFND-308).
        var isBootstrapAdmin = server.IsGitHubCom
            && !string.IsNullOrWhiteSpace(bootstrapLogin)
            && string.Equals(bootstrapLogin, login, StringComparison.OrdinalIgnoreCase);

        if (isBootstrapAdmin)
        {
            // Recovery path: promotes an EXISTING row, for "the admin signed in
            // before the variable was set". It is a no-op on a zero-user
            // instance — which is the whole of TFND-254 — so the flag below is
            // what makes the variable work on first run.
            await PromoteBootstrapAsync(ctx.HttpContext, githubId, ctx.HttpContext.RequestAborted);
        }

        ctx.Properties.Items.TryGetValue(SetupTokenItem, out var presented);

        var outcome = await ExternalSignIn.ResolveAsync(
            ctx.HttpContext,
            new ExternalSignIn.Profile(
                ctx.Scheme.Name, server.Subject(githubId), login, displayName, email, avatar,
                // TFND-308: the numeric id is unique within ONE GitHub server. github.com accounts stay
                // keyed on it, exactly as before; an Enterprise Server's are keyed on (scheme, server +
                // id) instead and never carry it, so neither can ever be matched to the other.
                GitHubUserId: server.IsGitHubCom ? githubId : null,
                // GitHub OAuth asserts nothing about multi-factor. Reporting
                // otherwise would satisfy an MFA requirement that was never met
                // — which is why the registry refuses to let a GitHub provider
                // be marked as requiring one.
                MfaAsserted: false),
            presented,
            bootstrapAdminLogin: isBootstrapAdmin,
            ctx.HttpContext.RequestAborted);

        if (!outcome.Ok)
        {
            // BOTH, and the second one is the one that works.
            //
            // OAuthHandler.CreateTicketAsync ignores the result set by Fail()
            // — it builds the ticket from context.Principal regardless. So a
            // refused sign-in was still issued a cookie, carrying the raw
            // OAuth identity: authenticated, with no name and no user row.
            // Every [Authorize] page then admitted it, because it genuinely
            // was authenticated. A wrong setup token got you the portfolio.
            //
            // The marker rides on the properties to HandleTicketReceived,
            // which runs immediately before SignInAsync and can actually stop
            // it. Fail() stays because it is correct for the OIDC path and
            // costs nothing here.
            ctx.Properties.Items[RefusedItem] = outcome.Reason;
            ctx.Fail(outcome.Reason!);
            return;
        }

        ctx.Principal = outcome.Principal;
    }

    /// <summary>
    /// An OIDC token, already validated by the handler (TFND-111).
    ///
    /// Claim names vary between issuers, so each is read with a fallback chain
    /// rather than assuming one shape. An issuer that supplies none of them for
    /// a display name falls back to the subject, which is ugly and honest —
    /// better than a blank row.
    /// </summary>
    internal static async Task HandleOidcTicket(TokenValidatedContext ctx)
    {
        var claims = ctx.Principal ?? throw new InvalidOperationException("oidc principal missing");

        var subject = claims.FindFirst("sub")?.Value
            ?? claims.FindFirst(ClaimTypes.NameIdentifier)?.Value
            ?? throw new InvalidOperationException("oidc subject missing");

        var email = claims.FindFirst("email")?.Value ?? claims.FindFirst(ClaimTypes.Email)?.Value;

        var login = claims.FindFirst("preferred_username")?.Value
            ?? email
            ?? subject;

        var displayName = claims.FindFirst("name")?.Value
            ?? claims.FindFirst(ClaimTypes.Name)?.Value
            ?? login;

        // `amr` is the standard's own answer to "how did they authenticate".
        // Absent means the issuer did not say — which is NOT the same as "no
        // MFA happened", but it is the only thing this end can verify, and a
        // requirement satisfied by an absence would not be a requirement.
        var mfa = claims.FindAll("amr")
            .Any(c => c.Value is "mfa" or "otp" or "hwk" or "swk" or "sc" or "fpt" or "face" or "pin");

        // The setup token rides on the authentication properties, which are
        // null when the handler is invoked outside a challenge it started.
        string? presented = null;
        ctx.Properties?.Items.TryGetValue(SetupTokenItem, out presented);

        var outcome = await ExternalSignIn.ResolveAsync(
            ctx.HttpContext,
            new ExternalSignIn.Profile(
                ctx.Scheme.Name, subject, login, displayName, email,
                AvatarUrl: claims.FindFirst("picture")?.Value,
                GitHubUserId: null,
                MfaAsserted: mfa),
            presented,
            // GITHUB_BOOTSTRAP_ADMIN_LOGIN names a GitHub login, so it says
            // nothing about an OIDC identity. An OIDC first-claim still needs
            // the setup token.
            bootstrapAdminLogin: false,
            ctx.HttpContext.RequestAborted);

        if (!outcome.Ok)
        {
            // OpenIdConnectHandler DOES honour Fail() here, so this path was
            // never issuing a cookie it should not have. The marker is set
            // anyway so both providers refuse through one guard rather than
            // relying on two different framework behaviours staying true.
            ctx.Properties!.Items[RefusedItem] = outcome.Reason;
            ctx.Fail(outcome.Reason!);
            return;
        }

        ctx.Principal = outcome.Principal;
    }

    /// <summary>
    /// The bootstrap-login recovery path, kept from before the registry.
    ///
    /// Promotes an EXISTING row. It covers "the admin signed in before
    /// GITHUB_BOOTSTRAP_ADMIN_LOGIN was set", which is otherwise unrecoverable
    /// without database access — and it deliberately does not create a row,
    /// because creating one would consume the first-run condition that the
    /// setup token guards.
    /// </summary>
    private static async Task PromoteBootstrapAsync(HttpContext http, long githubId, CancellationToken ct)
    {
        var db = http.RequestServices.GetRequiredService<FindingsDbContext>();
        var user = await db.Users.FirstOrDefaultAsync(u => u.GitHubUserId == githubId, ct);
        if (user is null) return;

        if (user is { IsApproved: true, IsAdmin: true }) return;

        var wasAdmin = user.IsAdmin;
        user.IsApproved = true;
        user.IsAdmin = true;

        // TFND-140: promoting a login to administrator via GITHUB_BOOTSTRAP_ADMIN_LOGIN
        // is as privileged and as unrecorded as claiming the first-run seat. Record
        // it too — but only when it actually grants admin, so a repeat sign-in by an
        // already-promoted admin does not write a row every time.
        if (!wasAdmin)
        {
            var audit = http.RequestServices.GetRequiredService<Tamp.Findings.Application.Auditing.AuditLog>();
            var remote = http.Connection.RemoteIpAddress?.ToString();
            audit.RecordSystem(
                Tamp.Findings.Application.Auditing.AuditActions.AdminBootstrapPromoted,
                Tamp.Findings.Domain.Values.AuditClass.Access,
                subjectId: user.Id, subjectKind: nameof(User),
                detail: $"{user.Login} ({user.DisplayName}) promoted to administrator via "
                      + "GITHUB_BOOTSTRAP_ADMIN_LOGIN"
                      + (remote is { Length: > 0 } ? $" from {remote}" : ""));
        }

        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// The last gate before a cookie exists.
    ///
    /// Runs immediately before SignInAsync, and HandleResponse() here returns
    /// from HandleRequestAsync BEFORE the sign-in call — which is what makes
    /// this able to stop a ticket that the per-provider events could not.
    ///
    /// Two conditions refuse:
    ///
    ///   1. An explicit refusal recorded by the provider's ticket handler.
    ///
    ///   2. A principal with no <see cref="TampUserIdClaim"/>. That claim is
    ///      only ever set from a real user row, so its absence means the
    ///      identity did not come from ExternalSignIn — no approved account
    ///      stands behind it. Checking the invariant rather than trusting the
    ///      event is the point: this holds whether or not a given handler's
    ///      Fail() is honoured, and it is exactly what was missing when a
    ///      rejected setup token still produced a signed-in session.
    /// </summary>
    internal static Task HandleTicketReceived(TicketReceivedContext ctx)
    {
        // Declared up front: with the null-conditional call the compiler cannot
        // see it as definitely assigned, and properties genuinely can be null.
        string? refused = null;
        ctx.Properties?.Items.TryGetValue(RefusedItem, out refused);

        var identified = ctx.Principal?.HasClaim(c => c.Type == TampUserIdClaim) == true;
        if (refused is null && identified) return Task.CompletedTask;

        // Never let a refusal fall through as a generic error: "remote_failure"
        // on a wrong setup token is precisely the message that sent someone
        // hunting the wrong problem.
        var reason = refused ?? "remote_failure";

        ctx.Response.Redirect($"/signin?error={reason}");
        ctx.HandleResponse();
        return Task.CompletedTask;
    }

    /// <summary>
    /// Land a failed round-trip back on the sign-in page with a reason it can
    /// render, rather than on a framework error page.
    /// </summary>
    internal static Task HandleRemoteFailure(RemoteFailureContext ctx)
    {
        ctx.Response.Redirect($"/signin?error={FailureReason(ctx.Failure)}");
        ctx.HandleResponse();
        return Task.CompletedTask;
    }

    /// <summary>
    /// Map a failure to a token the sign-in page knows how to explain.
    ///
    /// The known reasons pass through by name; everything else collapses to
    /// "remote_failure" rather than echoing an exception message into a query
    /// string, which is how internal detail ends up in a browser history and a
    /// proxy log.
    /// </summary>
    internal static string FailureReason(Exception? failure) => failure?.Message switch
    {
        "not_approved" => "not_approved",
        "setup_token" => "setup_token",
        "domain_not_allowed" => "domain_not_allowed",
        "mfa_required" => "mfa_required",
        "login_taken" => "login_taken",
        _ => "remote_failure",
    };
}
