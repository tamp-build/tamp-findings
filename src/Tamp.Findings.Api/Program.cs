using Tpl = Tamp.Findings.Domain.Risk.PolicyTemplateDefaults;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Application.Authentication;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application;
using Tamp.Findings.Web.Components;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Api.Authentication;
using Tamp.Findings.Api.Endpoints;
using Tamp.Findings.Api.Services;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Data;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// Raise both the request-body limit (Kestrel) and the form value count limit
// so coverage ingest, which bundles every source file in the scan scope, can
// post a few MB of payload without the framework refusing it. 100 MB ceiling
// is generous for a single-repo scan; cap stays well below shenanigan territory.
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 100L * 1024 * 1024);

// Behind a TLS-terminating reverse proxy / ingress in production: the proxy
// terminates TLS and forwards plain HTTP to the app. Without this, ASP.NET Core
// builds OAuth redirect URIs from the Host it actually sees (an internal
// address, scheme http://) — which GitHub rejects with "redirect_uri is not
// associated with this application".
//
// Trust X-Forwarded-Proto + X-Forwarded-Host (a TLS-terminating proxy sets
// both) so HttpContext.Request reflects the public-origin URL.
//
// Empty KnownNetworks/KnownProxies + ForwardLimit=null = trust the forwarding
// proxy regardless of source IP. This is only safe when the app is reachable
// ONLY through that proxy — keep it on an internal network or cluster Service,
// never a directly-exposed public port.
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor
                       | ForwardedHeaders.XForwardedProto
                       | ForwardedHeaders.XForwardedHost;
    o.KnownIPNetworks.Clear();
    o.KnownProxies.Clear();
});

// TFND-267: the document names the build it describes. It used to say "1.0.0" on every instance, which is how a
// customer instance could run newer code than the lab with nobody able to tell.
builder.Services.AddOpenApi(o => o.AddDocumentTransformer((doc, _, _) =>
{
    var build = Tamp.Findings.Application.Versioning.BuildInfo.Current;
    doc.Info.Version = build.Display;
    doc.Info.Description = $"tamp.findings {build.Display}"
        + (build.BuiltAt is { } at ? $", built {at:yyyy-MM-dd HH:mm} UTC" : "")
        + ". GET /version returns the same, machine-readably. See docs/VERSIONING.md.";
    return Task.CompletedTask;
}));

// Spec promises every error response is JSON. Without ProblemDetails,
// minimal API deserialization failures return 400 with empty body —
// adopters of /ingest/* (Tamp.Ingest.V1, etc.) can't debug a malformed
// payload because the wire response says nothing. AddProblemDetails +
// UseStatusCodePages downstream gives every 4xx/5xx a Problem Details
// JSON body (RFC 9457: { type, title, status, detail, instance }).
builder.Services.AddProblemDetails();

// Enums on the wire are strings, not ints — friendlier for hand-written
// payloads from scanners and for the agent surface in F11.
builder.Services.ConfigureHttpJsonOptions(o =>
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));

// Postgres connection comes from configuration: ConnectionStrings:Findings
// (env ConnectionStrings__Findings — what deploy/k8s sets) or TAMP_FINDINGS_DB
// (what deploy/docker sets). Local dev gets the docker-compose.dev value from
// appsettings.Development.json, which loads only in the Development environment
// — so there, set ConnectionStrings__Findings to override it, not TAMP_FINDINGS_DB.
//
// TFND-281: there is no fallback. A hard-coded localhost:5544 default meant a
// typo'd env var or an unmounted secret started the API anyway — pointed at a
// developer's test database (silently writing evidence into it on a dev box,
// failing later with a confusing connect error everywhere else).
static string? Setting(IConfiguration c, string key) =>
    string.IsNullOrWhiteSpace(c[key]) ? null : c[key];
var connectionString =
    Setting(builder.Configuration, "ConnectionStrings:Findings")
    ?? Setting(builder.Configuration, "TAMP_FINDINGS_DB")
    ?? throw new InvalidOperationException(
        "No database configured: ConnectionStrings:Findings is not set. Set the environment variable "
        + "ConnectionStrings__Findings (or TAMP_FINDINGS_DB) to the Postgres connection string. "
        + "Local development reads it from appsettings.Development.json when ASPNETCORE_ENVIRONMENT=Development.");

builder.Services.AddFindingsDb(connectionString);

// TFND-121 / ADR 0005: the POA&M due-date reminder used to be an Elsa Timer
// workflow. Elsa is removed — it was off by default and drove only this one
// sweep (approvals are a DB state machine in ApprovalService, independent of
// it), so a hosted worker is the simpler primitive the repo already uses for
// scheduled sweeps.
builder.Services.AddScoped<Tamp.Findings.Application.Poam.PoamReminderService>();
builder.Services.AddHostedService<Tamp.Findings.Api.Services.PoamReminderWorker>();

// IHttpClientFactory powers the SBOM registry enrichment service. A
// single named client is registered so the factory can pool sockets
// across enrichment calls.
builder.Services.AddHttpClient(Tamp.Findings.Application.Feeds.FeedHttp.ClientName);
builder.Services.AddScoped<SbomEnrichmentService>();
// TFND-310 (air-gap): every outbound feed URL, and whether each feed is used at all, from the "Feeds"
// configuration section (Feeds__Kev__Url etc.). Unset keys keep today's public URLs. Registered before
// AddFindingsApplication, whose TryAdd default is the unconfigured one.
builder.Services.AddSingleton(
    builder.Configuration.GetSection(Tamp.Findings.Application.Feeds.FeedOptions.Section)
        .Get<Tamp.Findings.Application.Feeds.FeedOptions>() ?? new Tamp.Findings.Application.Feeds.FeedOptions());
// Builds RiskInputs for an explicit CV-id set — drives the per-build
// evaluator. /aggregates still computes its own inline against the
// latest-canonical set; a future refactor can consolidate.
// TFND-25: project-scoped VEX statements suppress matching vulns from
// CVE counts + KEV count.

// TFND-26: CISA Known Exploited Vulnerabilities catalog. Service does
// the actual upsert; the hosted worker schedules it (startup + daily).
// TFND-23: check runs are published OUT OF BAND of the ingest that triggers
// them. The findings are stored by the time this is queued; a notification that
// holds a CI step open is worse than a late one.
builder.Services.AddSingleton<Tamp.Findings.Api.Services.CheckPublishQueue>();
builder.Services.AddHostedService<Tamp.Findings.Api.Services.CheckPublishWorker>();
builder.Services.TryAddSingleton(TimeProvider.System);

// TFND-11 (F10.5): a suppression's expiry date is the date it stops working,
// not the date of the next build that happens to touch the finding.
builder.Services.AddHostedService<Tamp.Findings.Api.Services.SuppressionExpiryWorker>();

// TFND-13 (F12.4): the retention window is enforced, not just recorded.
builder.Services.AddHostedService<Tamp.Findings.Api.Services.RetentionWorker>();

// The feed services themselves are registered by AddFindingsApplication (TFND-310: the admin's
// offline import in the UI shares them); only the timers live in the API host.
builder.Services.AddHostedService<Tamp.Findings.Api.Services.KevFeedSyncWorker>();
builder.Services.AddHostedService<Tamp.Findings.Api.Services.MaliciousPackageFeedSyncWorker>();   // TFND-211
// TFND-304: re-derives the stored project statuses — hourly for the verdicts that move with the
// clock (SBOM age, POA&M due dates), and on demand for writers whose change reaches many projects.
builder.Services.AddHostedService<Tamp.Findings.Api.Services.ProjectStatusRefreshWorker>();

// TFND-149 / ADR 0004 §3.3: the gate-enforcement lock is sourced from
// deployment CONFIG, not the database. When the platform team locks it here it
// overrides the stored InstanceSettings and the in-app admin cannot change it —
// the lever belongs to whoever controls the deployment. Advisory/unlocked when
// unset, so a fresh install and the OSS default are unaffected.
var enforcementLocked =
    builder.Configuration.GetValue<bool?>("Enforcement:Locked")
    ?? Environment.GetEnvironmentVariable("TAMP_FINDINGS_ENFORCEMENT_LOCKED") == "true";
var enforcementModeRaw =
    builder.Configuration["Enforcement:Mode"]
    ?? Environment.GetEnvironmentVariable("TAMP_FINDINGS_ENFORCEMENT_MODE");
var enforcementConfigMode =
    Enum.TryParse<Tamp.Findings.Domain.Values.EnforcementMode>(enforcementModeRaw, ignoreCase: true, out var cfgMode)
        ? cfgMode
        : Tamp.Findings.Domain.Values.EnforcementMode.Enforcing; // locking without a named mode means "enforce"
builder.Services.AddSingleton(new InstanceEnforcementPolicy(enforcementLocked, enforcementConfigMode));

// TFND-159: the provenance trust root — public keys this deployment trusts to
// have signed inbound DSSE attestations, from config (Provenance:PublicKeys, an
// array of PEM public keys) or a single env key. Empty = nothing verifies, and
// SSDF PS.2.1 stays "Partial (unverified)" rather than falsely "Yes".
var provenancePems = (builder.Configuration.GetSection("Provenance:PublicKeys").Get<string[]>() ?? []).ToList();
var provenanceEnvKey = Environment.GetEnvironmentVariable("TAMP_FINDINGS_PROVENANCE_PUBLIC_KEY");
if (!string.IsNullOrWhiteSpace(provenanceEnvKey)) provenancePems.Add(provenanceEnvKey);
builder.Services.AddSingleton(Tamp.Findings.Application.Provenance.ProvenanceTrustRoot.FromPems(provenancePems));
builder.Services.AddSingleton<Tamp.Findings.Application.Provenance.DsseVerifier>();

// TFND-160: the OUTBOUND attestation signing key, from config
// (Attestation:SigningKey / TAMP_FINDINGS_ATTESTATION_SIGNING_KEY, a PEM private
// key). None configured => attestations are signed off by name but not
// key-backed, and the export says so.
var attestationSigningPem = builder.Configuration["Attestation:SigningKey"]
    ?? Environment.GetEnvironmentVariable("TAMP_FINDINGS_ATTESTATION_SIGNING_KEY");
builder.Services.AddSingleton(Tamp.Findings.Application.Provenance.AttestationSigner.FromPem(attestationSigningPem));

builder.Services.AddCors(options =>
{
    // Closed by default (Sonar S5122). Browsers are not a client of this API: the UI is same-origin Blazor
    // Server, and ingest, MCP and the CLI gate are not browsers, so none of them needs CORS. An operator who
    // genuinely hosts a browser client on another origin allows it explicitly, by origin, with
    // Cors:AllowedOrigins (env: Cors__AllowedOrigins__0, Cors__AllowedOrigins__1, ...).
    var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];
    options.AddDefaultPolicy(p =>
    {
        if (allowedOrigins.Length > 0)
            p.WithOrigins(allowedOrigins).AllowAnyHeader().AllowAnyMethod();
    });
});

// TFND-4 OIDC sign-in. Cookie session + GitHub OAuth challenge.
// Durable key ring, BEFORE auth (TFND-137). The cookie handler reads data
// protection when it is configured, and an ephemeral ring means every restart
// signs out every user — and a second replica cannot read the first one's
// cookies at all.
builder.Services.AddTampFindingsDataProtection();

builder.Services.AddTampFindingsAuth(builder.Configuration);

// TFND-111: identity providers configured in the DATABASE, registered at
// runtime rather than at startup. This is what makes adding or disabling one
// take effect without a redeploy — the rows are the source of truth and the
// running schemes are derived from them.
//
// The HOST's data protection is deliberately left alone. Provider secrets get
// their own database-backed key ring (ProviderSecretProtector) because they must
// survive a restart; putting the host's on the database too would make Blazor's
// render-mode payload and the auth cookie depend on it, and a database outage
// would become a 500 on every URL instead of a screen that says "Unavailable".
builder.Services.AddSingleton<DynamicProviderStore>();
builder.Services.AddSingleton<DynamicSchemeRegistry>();
builder.Services.AddSingleton<IConfigureOptions<OAuthOptions>, DynamicOAuthOptions>();
builder.Services.AddSingleton<IConfigureOptions<OpenIdConnectOptions>, DynamicOidcOptions>();
// The framework's post-configure steps (StateDataFormat, the OIDC configuration
// manager) are normally registered by AddOAuth/AddOpenIdConnect. Database-registered
// schemes never call those, so without these a DB provider challenge throws a
// NullReferenceException in BuildChallengeUrl (and an OIDC one cannot start at all).
// TryAddEnumerable keeps this a no-op when the static GitHub scheme already added it.
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<
    IPostConfigureOptions<OAuthOptions>, OAuthPostConfigureOptions<OAuthOptions, OAuthHandler<OAuthOptions>>>());
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<
    IPostConfigureOptions<OpenIdConnectOptions>, OpenIdConnectPostConfigureOptions>());
builder.Services.AddHostedService<IdentityProviderStartup>();

// What the sign-in page renders a button for. Scoped because it asks the
// scheme provider, and the set of schemes changes when a provider is added or
// disabled without a redeploy — a singleton would cache the answer past the
// change it exists to reflect.
builder.Services.AddScoped<ISignInOptions, SignInOptionsProvider>();

// Lets /_framework through the authorization gate so an anonymous visitor can
// boot the circuit that renders the sign-in page. See the type for the two
// approaches that do NOT work (TFND-126).
builder.Services.AddSingleton<
    Microsoft.AspNetCore.Authorization.IAuthorizationMiddlewareResultHandler,
    Tamp.Findings.Api.Authentication.FrameworkAssetAuthorizationHandler>();

// TFND-40 / ADR 0002. The Blazor UI lives in Tamp.Findings.Web (a Razor Class
// Library) and is hosted here — one process, one port, one cookie, so the
// single-image deployment (TFND-4) holds. Interactivity is declared per
// component rather than globally: the dense screens want InteractiveServer,
// while the attestation (a print target feeding the PDF generator) and sign-in
// stay static SSR.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

// Flows the signed-in user into components so [Authorize] and
// AuthorizeRouteView can see them.
builder.Services.AddCascadingAuthenticationState();

// Current client / project / component / build / spine / selection, read from
// the route. Scoped, so one instance per circuit — the sidebar scope card, the
// header URL chip and every screen body all read the same answer rather than
// each parsing the URL for themselves (TFND-63).
builder.Services.AddScoped<Tamp.Findings.Web.Routing.RouteScope>();

// Row density and the per-build delta toggle. Persona-dependent rather than
// screen-dependent — the four personas want very different densities of the
// same data, which the brief called the central design problem (TFND-66).
builder.Services.AddScoped<Tamp.Findings.Web.Routing.ViewPreferences>();
// ViewPreferences reads its cookies off the current request — the page request
// for static renders, the circuit's connection for interactive ones (TFND-270).
builder.Services.AddHttpContextAccessor();

// The signed-in user resolved to a Principal at a scope. Every gated screen
// needs it, because the design disables an action and says why rather than
// hiding it (TFND-80).
builder.Services.AddScoped<Tamp.Findings.Web.Security.CurrentUser>();

// Localization (TFND-67). Strings live in resources, never in markup.
//
// The pseudo-locale decorator sits ON TOP of the real localizer, so a string
// only gets accented if it went through the catalogue — anything still plain
// ASCII under ?culture=qps-ploc is a hardcoded literal. That is the test, and
// it only works at this seam.
builder.Services.AddLocalization(o => o.ResourcesPath = "Resources");
builder.Services.AddScoped(typeof(Microsoft.Extensions.Localization.IStringLocalizer<>),
    typeof(Tamp.Findings.Web.Localization.PseudoStringLocalizer<>));

// Authorization, query/command services and the audit write path all live
// behind this one call, shared by the API endpoints, the Blazor components and
// (in process) the MCP tools. Empty until TFND-68.
builder.Services.AddFindingsApplication();

// Bearer-token auth for /ingest/*. Each request brings a cli_/prj_
// token; the filter validates + stashes the row, the endpoints
// scope-check resolved Client/Project against it.
builder.Services.AddScoped<Tamp.Findings.Api.Authentication.IngestAuthFilter>();

// TFND-12 (F11): the MCP server, hosted IN THIS PROCESS.
//
// In-process rather than a sidecar so the tools call the Application layer
// directly (ADR 0002) — an agent's read goes through the same
// CapabilityEvaluator a human's does. A separate host would need its own copy
// of that decision, and two copies drift.
//
// Registering it is not the same as serving it: the endpoint is gated on the
// McpEnabled instance setting, which is off until an operator turns it on.
builder.Services.AddMcpServer(options =>
    {
        options.ServerInfo = new ModelContextProtocol.Protocol.Implementation
        {
            Name = "tamp.findings",
            Version = typeof(Program).Assembly.GetName().Version?.ToString() ?? "0.0.0",
        };
    })
    // Stateless, and that is load-bearing rather than incidental: the agent's
    // identity lives on a SCOPED AgentContext that the auth middleware fills in
    // per request, so a tool and the middleware that authorised it have to share
    // one DI scope. A long-lived session would put them in different scopes and
    // AgentContext.Require() would throw — loudly, which is the right failure,
    // but do not turn sessions on without moving the identity with them.
    .WithHttpTransport(options => options.Stateless = true)
    .WithTools<Tamp.Findings.Mcp.FindingsTools>();

var app = builder.Build();

// Run pending migrations on startup so adopters don't need to remember
// `dotnet ef`. Test hosts opt out via TAMP_FINDINGS_SKIP_MIGRATE. Read it from
// configuration (which includes environment variables) rather than the raw
// environment, so a WebApplicationFactory can set it HOST-LOCALLY via
// UseSetting instead of mutating the process-global environment — a global set
// races every other test host booting in parallel (TFND-173).
if (app.Configuration["TAMP_FINDINGS_SKIP_MIGRATE"] != "true")
{
    using var scope = app.Services.CreateScope();
    var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
    db.Database.Migrate();

    // TFND-8 (F7.2): keep the built-in paid-component registry current.
    //
    // Idempotent, and it never writes the cost, currency, support date or
    // enabled flag — those belong to the operator. An upgrade can add a vendor
    // without overwriting what somebody recorded about their own contract.
    await Tamp.Findings.Application.SystemAdmin.PaidComponentRegistry.SeedAsync(db);

    // TFND-307 (ADR 0020): the built-in github.com source host. The migration inserts it too; this
    // keeps its name, kind and address ours on every start, and never touches enabled or runner roots.
    await Tamp.Findings.Application.SourceHosts.SourceHostService.SeedAsync(db);

    // TFND-204: seed approximate LLM token prices if the table is empty. Insert-if-absent (never
    // overwrite) — an admin's corrected price is theirs to keep; a new price is a new dated row.
    if (!await db.ModelPrices.AnyAsync())
    {
        db.ModelPrices.AddRange(Tamp.Findings.Domain.Entities.ModelPriceDefaults.Build());
        await db.SaveChangesAsync();
    }

    // Arm the administrator claim token if nobody has signed in yet
    // (TFND-126). Printed to the container log because whoever can read the
    // log is the operator — that possession is what the token proves.
    //
    // Disarmed the moment any user exists, so restarting an in-use instance
    // never prints a live claim token.
    var setup = scope.ServiceProvider.GetRequiredService<Tamp.Findings.Application.Setup.SetupToken>();
    setup.Arm(await db.Users.CountAsync());
    if (setup.ValueForStartupLog is { } claimToken)
    {
        var banner = new string('=', 68);
        Console.WriteLine();
        Console.WriteLine(banner);
        Console.WriteLine("  tamp.findings is UNCLAIMED — no administrator exists yet.");
        Console.WriteLine();
        Console.WriteLine("  Sign in and enter this setup token to claim the admin seat:");
        Console.WriteLine();
        Console.WriteLine($"      {claimToken}");
        Console.WriteLine();
        Console.WriteLine("  It is shown only while the instance is unclaimed, and it is not");
        Console.WriteLine("  stored anywhere. A wrong token creates no account.");
        Console.WriteLine(banner);
        Console.WriteLine();
    }
    // Ensure exactly one system-default RiskPolicy exists. Seeded from
    // RiskPolicyDefaults so the v1 weights stay in one place; admins can
    // edit the seed row in place after first run.
    if (!await db.RiskPolicies.AnyAsync(p => p.IsDefault))
    {
        db.RiskPolicies.Add(new Tamp.Findings.Domain.Entities.RiskPolicy
        {
            Name = Tamp.Findings.Domain.Risk.RiskPolicyDefaults.TampStandardV1Name,
            Description = "System-seeded default. Editable — admins can tune the weights or clone to start a new policy.",
            IsDefault = true,
            IsSeeded = true,
            Config = Tamp.Findings.Domain.Risk.RiskPolicyDefaults.BuildTampStandardV1(),
        });
        await db.SaveChangesAsync();
    }

    // Seed the federal policy alongside the default, for contract work
    // that specifies dynamic analysis (SSDF PW.8.1 / 800-53 SA-11(8)).
    // Deliberately NOT IsDefault: adopting it is a per-project decision
    // via Project.RiskPolicyId, so its arrival never rescores anyone.
    // Idempotent on name — an admin who renames or deletes it won't have
    // it silently reappear under the old name on the next boot.
    var federalName = Tamp.Findings.Domain.Risk.RiskPolicyDefaults.TampFederalV1Name;
    if (!await db.RiskPolicies.AnyAsync(p => p.Name == federalName))
    {
        db.RiskPolicies.Add(new Tamp.Findings.Domain.Entities.RiskPolicy
        {
            Name = federalName,
            Description = "Adds DAST scoring (dastSevere / dastLow) and expects all six scanner classes. "
                        + "Schema 2 — weights are relative and normalise to 100. Assign per project; not the system default.",
            IsDefault = false,
            IsSeeded = true,
            Config = Tamp.Findings.Domain.Risk.RiskPolicyDefaults.BuildTampFederalV1(),
        });
        await db.SaveChangesAsync();
    }

    // Seed the shipped policy templates (ADR 0007 / TFND-182): the strictness
    // ladder Tamp Standard < FedRAMP Low < Moderate < High + GovRAMP Core. Each
    // links its scoring RiskPolicy (Standard → default, the enforcing ones → Tamp
    // Federal). A fresh install gets all five; an existing install gets any new
    // ones plus corrections to the still-unedited seeds (Version == 1). A seed an
    // admin has edited (Version > 1) is left alone. Nothing inherits a template
    // until a client picks one, so seeding never changes an existing effective policy.
    {
        var defaultPolicyId = await db.RiskPolicies.Where(p => p.IsDefault).Select(p => (Guid?)p.Id).FirstOrDefaultAsync();
        var federalPolicyId = await db.RiskPolicies
            .Where(p => p.Name == Tamp.Findings.Domain.Risk.RiskPolicyDefaults.TampFederalV1Name)
            .Select(p => (Guid?)p.Id).FirstOrDefaultAsync();

        var seeds = new (string Name, Func<Tamp.Findings.Domain.Risk.PolicyLayer> Build, Guid? Scoring)[]
        {
            (Tpl.TampStandardName,    Tpl.BuildTampStandard,   defaultPolicyId),
            (Tpl.FedRampLowName,      Tpl.BuildFedRampLow,     federalPolicyId),
            (Tpl.FedRampModerateName, Tpl.BuildFedRampModerate, federalPolicyId),
            (Tpl.FedRampHighName,     Tpl.BuildFedRampHigh,    federalPolicyId),
            (Tpl.GovRampCoreName,     Tpl.BuildGovRampCore,    federalPolicyId),
            // The tamp-ecosystem module archetypes (non-federal): scored by the
            // default policy like Tamp Standard, but enforcing per their layer.
            (Tpl.TampModuleLibraryName,   Tpl.BuildTampModuleLibrary,   defaultPolicyId),
            (Tpl.TampModuleContainerName, Tpl.BuildTampModuleContainer, defaultPolicyId),
            (Tpl.TampModuleServiceName,   Tpl.BuildTampModuleService,   defaultPolicyId),
        };

        var changed = false;
        foreach (var (name, build, scoring) in seeds)
        {
            var existing = await db.PolicyTemplates.FirstOrDefaultAsync(t => t.Name == name);
            if (existing is null)
            {
                db.PolicyTemplates.Add(new Tamp.Findings.Domain.Entities.PolicyTemplate
                {
                    Name = name, Version = 1, IsSeeded = true,
                    Layer = build(), RiskPolicyId = scoring, CreatedByLogin = "system",
                });
                changed = true;
            }
            else if (existing.IsSeeded && existing.Version == 1)
            {
                existing.Layer = build();
                existing.RiskPolicyId ??= scoring;
                existing.UpdatedAt = DateTimeOffset.UtcNow;
                changed = true;
            }
        }
        if (changed) await db.SaveChangesAsync();
    }

    // Ingest the SHIPPED OSCAL control catalog + baseline profiles on startup
    // (TFND-180 / v3 §6). The catalog ships with the product (Content/oscal/), so
    // a fresh deploy stands up with the full NIST 800-53 Rev 5 catalog by default
    // — air-gap safe, no network fetch. Idempotent by the catalog file's hash:
    // re-imports only when the shipped file changes, and retains the prior
    // catalog (an attestation cites the version it signed against). Falls back to
    // the curated subset only if the shipped files are absent.
    var oscalDir = Path.Combine(builder.Environment.ContentRootPath, "Content", "oscal");
    var catalogPath = Path.Combine(oscalDir, "catalog.json");
    if (File.Exists(catalogPath))
    {
        // ControlCatalogImportService owns the hash check, the retire-then-add and the
        // prior-version retention, so the operator's upload path (TFND-180) behaves
        // identically to this one. It used to live here inline, which is precisely why
        // there was nowhere for the upload to get it.
        var import = scope.ServiceProvider
            .GetRequiredService<Tamp.Findings.Application.Compliance.Oscal.ControlCatalogImportService>();

        var profiles = new Dictionary<Tamp.Findings.Domain.Compliance.BaselineLevel, Stream>();
        void AddProfile(Tamp.Findings.Domain.Compliance.BaselineLevel level, string file)
        {
            var path = Path.Combine(oscalDir, file);
            if (File.Exists(path)) profiles[level] = File.OpenRead(path);
        }
        AddProfile(Tamp.Findings.Domain.Compliance.BaselineLevel.Low, "baseline-low.json");
        AddProfile(Tamp.Findings.Domain.Compliance.BaselineLevel.Moderate, "baseline-moderate.json");
        AddProfile(Tamp.Findings.Domain.Compliance.BaselineLevel.High, "baseline-high.json");

        try
        {
            using var cat = File.OpenRead(catalogPath);
            await import.ImportShippedAsync(
                cat, profiles, "usnistgov/oscal-content · OSCAL 1.2 catalog (shipped)");
        }
        finally
        {
            foreach (var s in profiles.Values) s.Dispose();
        }
    }
    else if (!await db.ControlCatalogs.AnyAsync())
    {
        // Fallback: no shipped OSCAL files → the curated subset keeps the screen
        // and the profile endpoint working.
        db.ControlCatalogs.Add(new Tamp.Findings.Domain.Entities.ControlCatalog
        {
            Name = Tamp.Findings.Domain.Compliance.ControlCatalogDefaults.CatalogName,
            Source = "Curated 800-53 Rev 5 subset (no OSCAL catalog shipped)",
            Version = Tamp.Findings.Domain.Compliance.ControlCatalogDefaults.CatalogVersion,
            IsSeeded = true,
            IsCurrent = true,
            Controls = Tamp.Findings.Domain.Compliance.ControlCatalogDefaults.Build80053Rev5(),
        });
        await db.SaveChangesAsync();
    }
    if (!await db.Frameworks.AnyAsync())
    {
        db.Frameworks.AddRange(Tamp.Findings.Domain.Compliance.FrameworkDefaults.Build());
        await db.SaveChangesAsync();
    }
    // Backfill Baseline (TFND-177) on frameworks seeded before the column existed.
    var baselineBySlug = Tamp.Findings.Domain.Compliance.FrameworkDefaults.Build()
        .ToDictionary(f => f.Slug, f => f.Baseline);
    var unbaselined = await db.Frameworks
        .Where(f => f.Baseline == Tamp.Findings.Domain.Compliance.BaselineLevel.None)
        .ToListAsync();
    var fixedAny = false;
    foreach (var f in unbaselined)
        if (baselineBySlug.TryGetValue(f.Slug, out var bl) && bl != Tamp.Findings.Domain.Compliance.BaselineLevel.None)
        {
            f.Baseline = bl;
            fixedAny = true;
        }
    if (fixedAny) await db.SaveChangesAsync();

    // Seed the shipped EO/memo mandate corpus (ADR 0011). Ships with the product
    // (Content/eo/), so a fresh deploy stands up with the registry populated —
    // air-gap safe, no network fetch. Idempotent: instruments/directives upsert by
    // natural key and status changes are only ever appended when missing.
    var eoPath = Path.Combine(builder.Environment.ContentRootPath, "Content", "eo", "eo-directives.json");
    if (File.Exists(eoPath))
    {
        await using var eoStream = File.OpenRead(eoPath);
        var corpus = await System.Text.Json.JsonSerializer.DeserializeAsync<Tamp.Findings.Application.Eo.EoCorpus>(
            eoStream, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        if (corpus is not null)
            await Tamp.Findings.Application.Eo.EoCorpusSeeder.SeedAsync(db, corpus);
    }

    // Seed the shipped CISA ZTMM v2.0 model (ADR 0010). Ships with the product
    // (Content/ztmm/), hash-seeded like the OSCAL catalog: re-imports only when the
    // file changes, retires the prior current model, keeps history for reproducibility.
    var ztmmPath = Path.Combine(builder.Environment.ContentRootPath, "Content", "ztmm", "ztmm-2.0.json");
    if (File.Exists(ztmmPath))
    {
        var bytes = await File.ReadAllBytesAsync(ztmmPath);
        var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));
        var currentModel = await db.MaturityModelCatalogs.FirstOrDefaultAsync(m => m.IsCurrent);
        if (currentModel?.ImportedSha != sha)
        {
            var model = System.Text.Json.JsonSerializer.Deserialize<Tamp.Findings.Domain.Entities.MaturityModelCatalog>(
                bytes, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
            if (model is not null)
            {
                model.ImportedSha = sha;
                model.IsSeeded = true;
                model.IsCurrent = true;
                if (currentModel is not null) { currentModel.IsCurrent = false; await db.SaveChangesAsync(); }
                db.MaturityModelCatalogs.Add(model);
                await db.SaveChangesAsync();
            }
        }
    }

    // Seed the shipped mandate pack (ADR 0010 §7). Idempotent by Version: retire the
    // prior current pack and add this one when the shipped version changes.
    var currentPack = await db.MandatePacks.FirstOrDefaultAsync(p => p.IsCurrent);
    if (currentPack?.Version != Tamp.Findings.Domain.Compliance.MandatePackDefaults.PackVersion)
    {
        if (currentPack is not null) { currentPack.IsCurrent = false; await db.SaveChangesAsync(); }
        db.MandatePacks.Add(Tamp.Findings.Domain.Compliance.MandatePackDefaults.Build());
        await db.SaveChangesAsync();
    }
}

// ForwardedHeaders MUST run before anything that reads Request.Scheme
// / Request.Host (auth, redirect builders, OAuth challenge URL
// generation). Goes first in the pipeline.
app.UseForwardedHeaders();

// TFND-267: every response names the build that produced it, so a log line or a captured request is enough to
// know which version answered: no second call, no guessing which instance is behind.
app.Use((ctx, next) =>
{
    ctx.Response.Headers["X-Tamp-Findings-Version"] = Tamp.Findings.Application.Versioning.BuildInfo.Current.Display;
    return next(ctx);
});

// Backstop for any 4xx/5xx that reaches the client with an empty
// body — pairs with AddProblemDetails() to ensure every error
// response carries a parseable JSON payload. Specifically catches
// the minimal-API deserialization 400 (record-binding failure) that
// otherwise returns Content-Length: 0.
// An unhandled exception becomes a Problem Details 500 (never an empty body), so an adopter can see
// that the sink failed instead of bisecting their payload.
app.UseExceptionHandler();
app.UseStatusCodePages();

app.UseCors();

// Static assets: stylesheets, fonts and the Blazor framework script.
//
// TFND-128 retired the React SPA, so UseDefaultFiles is gone with it — there is
// no index.html to rewrite `/` to, and Blazor's Portfolio page owns the root.
//
// Stylesheets and scripts are served `no-cache`: the browser keeps its copy but
// revalidates it (ETag, a cheap 304) on every load. Their URLs carry no
// version, and with no header of ours Cloudflare stamped max-age=14400, so for
// up to four hours after a deploy a returning browser ran new markup against
// the old app.css/interop.js — the build-activity heatmap (TFND-268) rendered
// every cell black, and the static header's copy-link and menus (TFND-270)
// depend on interop.js. Cloudflare's zone Browser Cache TTL turned out to
// override this header at the edge, so App.razor also versions every asset URL
// per build (?v=); no-cache stays as the origin's own intent and covers any
// path that reaches us without a proxy rewriting it.
// Fonts and images keep the default: they change rarely, and stale is harmless.
app.UseStaticFiles(new StaticFileOptions { OnPrepareResponse = StaticAssetCaching.Apply });
// NOTE: deliberately UseStaticFiles rather than MapStaticAssets.
//
// UseStaticFiles is middleware — it runs before routing and authorization, so
// stylesheets, fonts and the Blazor framework script are served without an
// authorization check. That is what we want: they are not secrets, and the
// sign-in page (TFND-126) has to load its own CSS and boot a circuit BEFORE
// the visitor is authenticated.
//
// MapStaticAssets was tried first and is the modern default, but it registers
// ENDPOINTS, which inherit the host's RequireAuthenticatedUser fallback policy
// — and marking them AllowAnonymous produced 200s with empty bodies for every
// asset, including the fingerprinted URLs its own Assets[] helper emits. The
// middleware path has no such interaction. Revisit only with a test that
// actually fetches an asset and asserts its length; a status code alone does
// not catch this.
//
// UseStaticFiles above already serves the RCL's wwwroot through the static
// web assets file provider, so _content/Tamp.Findings.Web/ resolves here.

// Culture negotiation. Accept-Language by default; ?culture=qps-ploc switches
// the running app into the pseudo-locale, which is how the ~40% expansion is
// verified per screen without a translator (TFND-67).
var supportedCultures = new[] { "en", Tamp.Findings.Web.Localization.PseudoLocale.CultureName };
app.UseRequestLocalization(new Microsoft.AspNetCore.Builder.RequestLocalizationOptions()
    .SetDefaultCulture("en")
    .AddSupportedCultures(supportedCultures)
    .AddSupportedUICultures(supportedCultures));

app.UseAuthentication();
app.UseAuthorization();

// TFND-12: bearer-token auth for the agent surface, attached to the PATH
// BRANCH rather than to each mapped route.
//
// MapMcp registers more than one route — the stream, and the POST that rides it
// — so a per-route filter would be one SDK upgrade away from leaving one
// uncovered. A branch covers whatever the SDK maps, today and after.
//
// It runs BEFORE the transport, so a bad token never reaches a tool and never
// opens a stream.
app.UseWhen(
    ctx => ctx.Request.Path.StartsWithSegments("/mcp"),
    branch => branch.UseMiddleware<Tamp.Findings.Api.Authentication.McpAuthMiddleware>());

app.UseAntiforgery();
app.MapOpenApi().AllowAnonymous();

// LIVENESS. Deliberately unconditional: it answers "is this process alive",
// and nothing else.
//
// It must NOT check the database. A failing liveness probe restarts the
// container, and restarting an application because Postgres is down turns a
// database outage into a crash loop that takes longer to recover from and
// destroys the logs that would explain it. Readiness is the probe that cares
// about dependencies — see /ready below.
app.MapGet("/health", () => Results.Ok(new { status = "ok", service = "tamp.findings.api",
        version = Tamp.Findings.Application.Versioning.BuildInfo.Current.Display }))
   .WithName("Health")
   .WithSummary("Liveness probe — is the process alive. Does not check the database.")
   .AllowAnonymous();

// WHICH BUILD (TFND-267). Anonymous on purpose: a CI job, an agent, or a person filing a report has to be able to
// tell which build an instance runs without credentials. It carries only what the image is labelled with anyway
// (the product version, the public repo's commit, the build time) and nothing about the deployment.
app.MapGet("/version", () => Results.Ok(Tamp.Findings.Api.Contracts.VersionResponse.Current()))
   .WithName("Version")
   .WithSummary("Which build of tamp.findings this instance runs: product version, git commit, build time. Anonymous. Quote 'display' when reporting an issue. See docs/VERSIONING.md.")
   .Produces<Tamp.Findings.Api.Contracts.VersionResponse>(StatusCodes.Status200OK)
   .AllowAnonymous();

// VIEW PREFERENCES (TFND-270). The header's density and deltas toggles are plain links here: the header
// renders statically, so it cannot run a click handler. Sets a cookie and goes back where the reader was.
// Anonymous: it touches nothing but the caller's own cookie. The return URL must be a same-site path, or this
// would be an open redirect.
app.MapGet(Tamp.Findings.Web.Routing.ViewPreferences.Endpoint,
        (HttpContext ctx, string? density, string? deltas, string? returnUrl) =>
        {
            var options = new CookieOptions
            {
                Path = "/",
                HttpOnly = true,
                // Always Secure: behind the Cloudflare tunnel the app sees plain HTTP, so IsHttps would drop it.
                // Browsers still accept Secure cookies on http://localhost for local development.
                Secure = true,
                SameSite = SameSiteMode.Lax,
                MaxAge = TimeSpan.FromDays(365),
                IsEssential = true,
            };
            if (Enum.TryParse<Tamp.Findings.Web.Routing.Density>(density, ignoreCase: true, out var d)
                && Enum.IsDefined(d))
                ctx.Response.Cookies.Append(Tamp.Findings.Web.Routing.ViewPreferences.DensityCookie, d.ToString(), options);
            if (bool.TryParse(deltas, out var on))
                ctx.Response.Cookies.Append(Tamp.Findings.Web.Routing.ViewPreferences.DeltasCookie, on ? "true" : "false", options);
            return Results.LocalRedirect(Tamp.Findings.Web.Routing.ViewPreferences.SafeReturnUrl(returnUrl));
        })
   .WithName("SetViewPreference")
   .ExcludeFromDescription()
   .AllowAnonymous();

// READINESS (TFND-13 / F12.1). Can this instance actually serve a request?
//
// 503 when the database is unreachable, so an orchestrator pulls it out of the
// load balancer rather than sending traffic that will 500. The distinction from
// liveness is the whole point of having two: readiness says "not now",
// liveness says "restart me", and a database outage is the first, never the
// second.
app.MapGet("/ready", async (FindingsDbContext db, CancellationToken ct) =>
    {
        try
        {
            // A short, cheap round trip. CanConnectAsync opens a connection and
            // nothing more — a probe that ran a real query would fail on a
            // slow database that is serving perfectly well.
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));

            return await db.Database.CanConnectAsync(timeout.Token)
                ? Results.Ok(new { status = "ready", service = "tamp.findings.api" })
                : Results.Json(
                    new { status = "not-ready", reason = "database unreachable" },
                    statusCode: StatusCodes.Status503ServiceUnavailable);
        }
        catch (Exception ex)
        {
            // The REASON is in the body, because a bare 503 from a readiness
            // probe is the least actionable thing an operator can be handed at
            // three in the morning. The type only — a connection-string
            // exception message can carry a host and a username.
            return Results.Json(
                new { status = "not-ready", reason = ex.GetType().Name },
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }
    })
   .WithName("Ready")
   .WithSummary("Readiness probe — can this instance serve requests. Checks the database.")
   .AllowAnonymous();

// Auth surface — challenge, callback (registered by the OAuth handler at
// /auth/github/callback), /auth/me, /auth/logout, /auth/denied.
app.MapAuth();

// TFND-255: GitHub OAuth credentials that are set but look like an unedited
// template. The provider was left unregistered, so there is no "Continue with
// GitHub" button to lead anyone to GitHub's 404 — but silence here is what made
// the original report confusing, so say it plainly once at startup.
if (Tamp.Findings.Api.Authentication.AuthExtensions.GitHubCredentialsLookTemplated)
{
    app.Services.GetRequiredService<ILoggerFactory>()
        .CreateLogger("Tamp.Findings.Auth")
        .LogWarning(
            "GitHub OAuth is NOT configured: GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET are set but "
            + "look like placeholder values from an example env file, so the provider was left "
            + "unregistered and GitHub sign-in is unavailable. Set real values from your GitHub "
            + "OAuth App. Note that a container started with 'docker run' bakes its environment "
            + "in — an env-file edit needs the container recreated, not restarted.");
}

// Ingest-token CRUD — SPA-facing, behind the cookie-auth fallback.
app.MapIngestTokens();
app.MapBadge();   // public anonymous status badge + admin mint/rotate

// TFND-12: the agent surface.
//
// AllowAnonymous at the ENDPOINT because this path carries its own bearer-token
// auth (see McpAuthMiddleware, branched onto /mcp above). Without it the host's
// cookie fallback policy would answer an agent with a sign-in redirect it
// cannot follow, and the failure would look like a broken server rather than a
// bad token.
app.MapMcp("/mcp").AllowAnonymous();

// Ingest endpoints — anonymous. Build script + future CI runners post to
// these from outside a browser; bearer-token auth for them is TFND-4
// follow-up work. Each endpoint flags itself .AllowAnonymous() to opt out
// of the FallbackPolicy.
app.MapIngest();
app.MapSbomIngest();
app.MapCoverageIngest();
app.MapScanRunIngest();
app.MapBuildRunIngest();
app.MapAnalysisCoverageIngest();
app.MapQualityGateIngest();
app.MapPostureIngest();
app.MapScanUsageIngest();   // TFND-204: LLM usage/cost telemetry per build
// TFND-134: the image a build produced, and the base image behind it.
app.MapContainerImageIngest();
app.MapSbomEnrich();
app.MapSbomVulnerabilities();
app.MapGate();
app.MapBuildEvidence();
app.MapComplianceProfile();
app.MapZtProfile();
app.MapConformanceRules();
app.MapConformanceDisposition();
app.MapConformanceIngest();
app.MapDecisionDiagnosticIngest();

// SPA-facing query endpoints — protected by the fallback policy
// (RequireAuthenticatedUser; see AuthExtensions) AND, since TFND-133, by the
// visibility boundary.
//
// The fallback policy only ever asked "is somebody signed in". These endpoints
// take client/project/component ids straight off the query string, so on a
// multi-client instance any authenticated user could read every tenant's
// evidence by supplying the id. The group filter refuses an id outside the
// caller's boundary with a 404 — never a 403, which would confirm it exists.
//
// A GROUP rather than a per-endpoint filter because there are a dozen of these
// and the thirteenth is the one that would forget.
var queries = app.MapGroup("").AddEndpointFilter<Tamp.Findings.Api.Authentication.VisibilityFilter>();

queries.MapCoverageDetail();
queries.MapTestResults();
queries.MapRawArtifacts();
queries.MapFindingsQuery();
queries.MapFindingsList();
queries.MapFindingsTree();
queries.MapDast();
queries.MapSbomComponents();
queries.MapSuppressions();
queries.MapSuppressionSets();   // TFND-314 / ADR 0021: named, reusable suppression bundles
queries.MapRoleAssignments();
queries.MapSourceHosts();   // TFND-307: the source-host registry (instance admin)
queries.MapAggregates();
queries.MapRiskPolicies();
queries.MapProjectScanReceipts();
queries.MapBuildEvaluation();
queries.MapVexStatements();
queries.MapPoamItems();
queries.MapSsdfAttestation();
queries.MapOscal();
queries.MapProjectVdp();
queries.MapSbomProvenance();
queries.MapHierarchyCreate();
// TFND-259: agent (mcp_) tokens over HTTP, so the MCP surface does not depend on
// a UI existing for an operator to get a token.
queries.MapAgentTokens();

// SPA fallback — any URL the API doesn't match (i.e. client-side
// routes like /projects/<id>/attestation) serves index.html so the
// React Router can pick it up on hydration. MUST come after all
// API routes; otherwise it would shadow them. AllowAnonymous so a
// signed-out visitor sees the SignInView rather than a 401.
// Blazor UI (TFND-40). Registered BEFORE the SPA fallback: an explicit route
// always beats a fallback, so the two frontends coexist on one origin with no
// path prefix and nothing to unwind at cutover (TFND-128). Blazor claims only
// the routes its components declare — today just /ui.
//
// Consequence while both are live: no Blazor page may claim "/" until the SPA
// is retired, or it shadows index.html.
// Serves the Blazor framework script. It ships in the
// microsoft.aspnetcore.app.internal.assets package as a static web asset and
// is reachable ONLY through this — UseStaticFiles cannot find it, which is why
// /_framework/blazor.web.js 404'd without it and no circuit ever booted.
//
// It registers ENDPOINTS, so these paths inherit the host's fallback policy —
// that is what FrameworkAssetAuthorizationHandler exists for. Do NOT add
// .AllowAnonymous() here: that produced 200 responses with EMPTY BODIES for
// every asset, which looks exactly like a working app with no styling.
app.MapStaticAssets();

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode()
    // AllowAnonymous at the ENDPOINT, [Authorize] at the COMPONENT. The host's
    // FallbackPolicy would otherwise gate _framework/blazor.web.js itself, so
    // an anonymous visitor could not boot the circuit that renders the sign-in
    // page — and would get a JSON 401 rather than a challenge. Per-page
    // authorization is handled by AuthorizeRouteView in Routes.razor, and the
    // real gate is the Application layer (ADR 0002), not this endpoint.
    .AllowAnonymous();

// TFND-128: no SPA fallback. Every route Blazor does not recognise now reaches
// Blazor's own NotFound, which renders inside the shell with the reader's
// navigation intact — rather than silently serving index.html for a URL nothing
// answers, which is how a typo used to look like a working page that failed to
// load.

app.Run();

// Surfaced for WebApplicationFactory<Program> in tests.
public partial class Program;
