using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Tamp.Findings.Application;

// Composition root for the application layer (ADR 0002).
//
// Every consumer — Tamp.Findings.Api, Tamp.Findings.Web and
// Tamp.Findings.Mcp — registers the same services through this one call, so
// none of them can end up with a different set of rules than the others.
//
// Fills up as work lands:
//   TFND-68  the capability model and authorization evaluator  [done]
//   TFND-73  the audit write path
//   later    query/command services, migrated out of Tamp.Findings.Api.Services
//
// The migration out of Api.Services is incremental by design — a big-bang move
// would destabilise ingest, which is not part of the TFND-40 redesign. It must
// still be finished: TFND-129 verifies Api.Services carries no business logic
// before the track closes.
public static class ApplicationServiceCollectionExtensions
{
    public static IServiceCollection AddFindingsApplication(this IServiceCollection services)
    {
        // Stateless and cheap. Registering it here rather than in each host is
        // the point of ADR 0002: Api, Web and Mcp cannot end up with different
        // authorization rules because there is only one registration.
        services.AddSingleton<Authorization.CapabilityEvaluator>();

        // Singleton and in-memory: the setup token is armed once at startup
        // and must not survive into the database, where it would become a
        // standing credential rather than a one-time claim.
        services.AddSingleton<Setup.SetupToken>();
        services.AddSingleton<Authorization.ScopeResolver>();

        // Scoped: it reads the DbContext, and the admin flag is read from the
        // DATABASE rather than from a claim, so a stale cookie cannot carry an
        // admin flag that has since been revoked.
        services.AddScoped<Authorization.PrincipalResolver>();

        // TFND-133 (F2.3): what a user may READ, as distinct from what they may
        // DO. Scoped for the same reason PrincipalResolver is — it reads the
        // assignment rows, and a stale cached answer is a stale access
        // decision.
        services.AddScoped<Authorization.VisibilityScope>();

        // Scoped, and deliberately NOT saving on its own: an audit entry joins
        // the same transaction as the change it describes, so it can never
        // survive a rolled-back action and an action can never commit without
        // its entry.
        services.AddScoped<Auditing.AuditLog>();

        // Moved here from Tamp.Findings.Api.Services (ADR 0002): the Blazor UI
        // needs them and cannot reference the API project. The migration is
        // incremental by design — a service moves when the first non-API
        // consumer needs it, not in a big bang that would destabilise ingest.
        services.AddScoped<Risk.RiskInputsBuilder>();
        services.AddScoped<Risk.ScoringPolicyResolver>();
        services.AddScoped<Risk.VexResolver>();
        services.AddScoped<Risk.BannedComponentService>();   // TFND-211
        services.AddScoped<Risk.EnforcementResolver>();
        services.AddScoped<Risk.CategoryFindingsQuery>();
        services.AddScoped<Code.FindingCodeQuery>();   // TFND-276
        services.AddScoped<ScanRuns.ScanRunQuery>();   // TFND-272: rescan history + scan receipts
        services.AddScoped<BuildRuns.BuildRunQuery>();   // TFND-292: tamp build runs — pass/fail, duration, slow targets
        services.AddScoped<Triage.FindingTriageService>();   // TFND-278
        services.AddScoped<History.FindingHistoryQuery>();   // TFND-284: what was found, which build fixed it
        services.AddScoped<Evidence.EvidenceQuery>();
        services.AddScoped<Risk.GateDecisionService>();
        services.AddScoped<Risk.GateFailureNotifier>();   // TFND-122
        services.AddScoped<Projects.ProjectHubQuery>();
        services.AddScoped<Projects.PublicReportQuery>();   // TFND-215
        services.AddScoped<Projects.PortfolioQuery>();
        services.AddSingleton<Projects.BuildUpdateNotifier>();   // TFND-224
        services.AddScoped<Projects.ScoreSnapshotService>();
        services.AddScoped<Projects.ProjectTrendQuery>();   // TFND-269: dated, time-windowed trends
        // TFND-304: each project's evaluated status, stored at write time so the portfolio reads
        // it instead of scoring the estate on every load. The queue is what writers hand
        // many-project changes to; the sweeper is what the refresh worker runs.
        services.AddScoped<Projects.ProjectStatusService>();
        services.AddScoped<Projects.ProjectStatusFingerprints>();
        services.AddSingleton<Projects.ProjectStatusRefreshQueue>();
        services.AddSingleton<Projects.ProjectStatusSweeper>();
        // The status evaluation is build-evaluation's (GateDecisionService), which resolves the
        // enforcement mode, so every host that stores a status needs the deployment's enforcement
        // lock. The API host registers the configured one (Program.cs, before this call); a host
        // that configures nothing gets the default Program.cs uses when the setting is unset —
        // unlocked. TryAdd, so a configured registration always wins.
        services.TryAddSingleton(new Risk.InstanceEnforcementPolicy(
            configLocked: false, Tamp.Findings.Domain.Values.EnforcementMode.Enforcing));
        // TFND-310: the outbound advisory feeds and their offline import. The API host registers the
        // options bound from the "Feeds" configuration section (Program.cs, before this call); any
        // other host gets the defaults — the public URLs, every feed on. TryAdd, so the configured
        // registration always wins.
        services.TryAddSingleton(new Feeds.FeedOptions());
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<Feeds.FeedReadingsCache>();
        services.AddScoped<Feeds.FeedStatusService>();
        services.AddScoped<Feeds.KevFeedSyncService>();
        services.AddScoped<Feeds.MaliciousPackageFeedSyncService>();
        services.AddHttpClient(Feeds.FeedHttp.ClientName);
        services.AddScoped<Projects.HierarchyService>();
        services.AddScoped<Explorer.FindingsExplorerQuery>();
        services.AddScoped<Explorer.DastExplorerQuery>();
        services.AddScoped<Explorer.SbomExplorerQuery>();
        services.AddScoped<Explorer.CoverageAndTestsQuery>();
        services.AddScoped<Explorer.HostAliasService>();
        services.AddScoped<Explorer.RuleBreakdownQuery>();
        services.AddScoped<Explorer.CostsAndLicensesQuery>();
        services.AddScoped<Costs.ScanCostQuery>();
        services.AddScoped<Licensing.LicenseResolutionService>();
        // TFND-7 (F6.2): "what pulls this in" — the edges were ingested from
        // the first SBOM and nothing rendered them.
        services.AddScoped<Explorer.DependencyPathQuery>();
        services.AddScoped<SystemAdmin.PaidComponentRegistry>();

        // TFND-11 (F10.5): reopening findings whose suppression has lapsed. In
        // Application rather than in the API host because it is a decision
        // about evidence, not a transport concern — and because the expiry has
        // to hold whether or not anyone is running the web host.
        services.AddScoped<Suppressions.SuppressionExpiryService>();
        // TFND-314 / ADR 0021: suppression sets, and applying a suppression change to existing findings.
        services.AddScoped<Suppressions.SuppressionReevaluationService>();
        services.AddScoped<Suppressions.SuppressionSetService>();

        // TFND-13 (F12.4): enforcing the retention window. The settings existed
        // and nothing read them, which is worse than not having them — a screen
        // saying "keep 90 days" over a database keeping everything forever.
        services.AddScoped<Retention.RetentionService>();
        services.AddScoped<Poam.PoamQuery>();
        services.AddScoped<Poam.PoamService>();
        // The domain consequence of an approved request, one per ApprovalKind.
        // Registered as IApprovalEffect so ApprovalService dispatches by kind.
        services.AddScoped<Approvals.IApprovalEffect, Poam.PoamRiskAcceptanceEffect>();   // TFND-117
        services.AddScoped<Approvals.IApprovalEffect, Poam.PoamCompletionEffect>();       // TFND-118
        services.AddScoped<Approvals.IApprovalEffect, Poam.PoamExtensionEffect>();        // TFND-119
        services.AddScoped<Approvals.IApprovalEffect, Vex.VexPublicationEffect>();        // TFND-120
        services.AddScoped<Approvals.IApprovalEffect, Vex.StalenessExemptionEffect>();   // TFND-225
        services.AddScoped<Approvals.IApprovalEffect, Compliance.ControlDowngradeEffect>(); // TFND-219
        services.AddScoped<Compliance.ControlDowngradeService>();
        services.AddScoped<Approvals.IApprovalEffect, Attestation.AttestationSignOffEffect>(); // TFND-123
        services.AddScoped<Approvals.IApprovalEffect, Policy.LoosenPolicyTemplateEffect>();   // TFND-179 / ADR 0007
        services.AddScoped<Approvals.IApprovalEffect, Policy.SwitchClientTemplateEffect>();   // TFND-179 / ADR 0007
        services.AddScoped<Vex.VexQuery>();
        services.AddScoped<Attestation.SsdfAttestationBuilder>();
        services.AddScoped<Attestation.AttestationExporter>();
        services.AddScoped<Attestation.AttestationSnapshotService>();
        services.AddScoped<Policy.PolicyService>();
        services.AddScoped<Policy.GateService>();
        services.AddScoped<Policy.PolicyResolver>();
        services.AddScoped<Policy.PolicyTemplateService>();
        services.AddScoped<Policy.PolicyPackService>();
        services.AddScoped<Policy.ClientPolicyService>();
        services.AddScoped<Compliance.ControlCatalogQuery>();
        services.AddScoped<Compliance.Oscal.OscalImportService>();
        services.AddScoped<Compliance.Oscal.ControlCatalogImportService>();
        services.AddScoped<Compliance.ConformanceQuery>();
        services.AddScoped<Compliance.ConformanceIngestService>();
        services.AddScoped<Compliance.ComplianceProfileQuery>();
        services.AddScoped<Compliance.ControlDispositionQuery>();
        services.AddScoped<Compliance.ConformanceRulesService>();
        services.AddScoped<Compliance.ConformanceRulesQuery>();
        services.AddScoped<Compliance.ConformanceGateQuery>();
        services.AddScoped<Compliance.ConformanceDispositionService>();
        services.AddScoped<Compliance.DecisionDiagnosticIngestService>();
        services.AddScoped<Compliance.DecisionDiagnosticsQuery>();
        services.AddScoped<Eo.EoRegistryQuery>();
        services.AddScoped<Zt.ZtProfileQuery>();
        services.AddScoped<Zt.ZtScoreQuery>();
        services.AddScoped<Zt.MandatePoamReconciler>();
        services.AddScoped<Projects.ProjectSettingsService>();
        services.AddScoped<SystemAdmin.SystemAdminService>();
        services.AddScoped<SystemAdmin.IdentityProviderService>();
        services.AddScoped<SourceHosts.SourceHostService>();   // TFND-307 / ADR 0020: the source-host registry
        // Singleton: it owns a key ring, and building one per request would
        // re-read the key table on every provider save.
        services.AddSingleton<SystemAdmin.ProviderSecretProtector>();
        services.AddScoped<Approvals.ApprovalService>();
        services.AddScoped<Projects.ClientQuery>();
        services.AddScoped<Ingest.IngestTokenService>();
        services.AddScoped<Ingest.CveReconciler>();

        // TFND-23: the GitHub App client. TFND-308 took the base address off
        // it: the API root is now per source host (api.github.com for the
        // built-in github.com, {web}/api/v3/ for an Enterprise Server), and the
        // publisher builds every request as an absolute URI from the SAME host
        // row that holds the App's key — which is what keeps one server's
        // credentials from being sent to another.
        services.AddHttpClient<GitHub.GitHubCheckPublisher>(http =>
        {
            // GitHub is a dependency, not a partner: a slow response must not
            // hold an ingest open.
            http.Timeout = TimeSpan.FromSeconds(20);
        });

        // TFND-309: commit statuses for Forgejo/Gitea, GitLab, Azure DevOps and Bitbucket Data Center,
        // and the dispatcher the check queue calls to pick between them and the GitHub check run. Same
        // shape as the GitHub client: no base address (every request is absolute, from the host row that
        // holds the token), the same 20 s ceiling, and the platform's default handler — so a private CA
        // is trusted through the container trust store, and there is no way to switch verification off.
        services.AddHttpClient<WriteBack.CommitStatusService>(http => http.Timeout = TimeSpan.FromSeconds(20));
        services.AddScoped<WriteBack.StatusPublishDispatcher>();
        services.AddScoped<Projects.ProjectKeyService>();

        // TFND-12: the agent surface.
        //
        // AgentContext is SCOPED and holds the resolved token for the request
        // being served. Registering it here rather than in the API host is what
        // stops a second host from inventing its own way to decide who an agent
        // is — the tools can only read it from this one place.
        services.AddScoped<Mcp.McpTokenService>();
        services.AddScoped<Mcp.AgentScope>();
        services.AddScoped<Mcp.AgentReadService>();
        services.AddScoped<Mcp.AgentAdminService>();
        services.AddScoped<Mcp.AgentPolicyService>();
        services.AddScoped<Mcp.AgentContext>();

        return services;
    }
}
