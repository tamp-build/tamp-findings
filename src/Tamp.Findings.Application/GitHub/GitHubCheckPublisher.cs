using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.GitHub;

/// <summary>
/// Writing a check run back to the commit that was scanned (TFND-23).
///
/// The dashboard acting AS ITSELF toward GitHub — distinct from OIDC sign-in,
/// which is browser identity. Different credential (a private key on the
/// server), different lifecycle (installations, not OAuth grants), different
/// threat model.
///
/// The ticket recorded this as blocked on a public URL. That gating applies to
/// inbound WEBHOOKS; this is outbound only, triggered by ingest, and an
/// outbound call needs no routable origin. What genuinely cannot be exercised
/// here is an end-to-end against real GitHub, which is why every decision worth
/// getting right — the verdict mapping, the summary, the JWT — lives in pure
/// code with tests, and only the transport is untested.
///
/// TFND-308: per HOST, not per instance. A project's repository is on a registered source host, and a
/// GitHub App belongs to one GitHub server, so the App's id and key, the check's name, the on/off switch
/// and the API address all come from that host's row — github.com (api.github.com, fixed) or a GitHub
/// Enterprise Server (<c>{web}/api/v3/</c> by default). The flow is identical on both: App JWT, the
/// repository's installation, an installation token, the check run. Keeping the credential and the
/// only address it may be sent to on the same row is what stops one server's App key from ever being
/// presented to another.
/// </summary>
public sealed class GitHubCheckPublisher
{
    private readonly FindingsDbContext _db;
    private readonly RiskInputsBuilder _inputs;
    private readonly ProviderSecretProtector _protector;
    private readonly AuditLog _audit;
    private readonly HttpClient _http;
    private readonly ILogger<GitHubCheckPublisher> _log;
    private readonly TimeProvider _clock;

    private readonly Risk.ScoringPolicyResolver _scoring;

    public GitHubCheckPublisher(
        FindingsDbContext db, RiskInputsBuilder inputs, ProviderSecretProtector protector,
        AuditLog audit, HttpClient http, ILogger<GitHubCheckPublisher> log, TimeProvider clock,
        Risk.ScoringPolicyResolver scoring)
    {
        _db = db;
        _inputs = inputs;
        _protector = protector;
        _audit = audit;
        _http = http;
        _log = log;
        _clock = clock;
        _scoring = scoring;
    }

    /// <summary>
    /// Publish the check for one build, if this instance is configured to and
    /// this project maps to a repository.
    ///
    /// Returns why it did nothing rather than silently doing nothing: a check
    /// that never appears is indistinguishable from one that passed, and the
    /// reason belongs somewhere an operator can read it.
    /// </summary>
    public async Task<PublishOutcome> PublishAsync(
        Guid projectId, string commitSha, CancellationToken ct = default)
    {
        var project = await _db.Projects.AsNoTracking()
            .Include(p => p.Client)
            .Include(p => p.SourceHost)
            .SingleOrDefaultAsync(p => p.Id == projectId, ct);

        if (project?.RepoPath is not { Length: > 0 } repository || project.SourceHost is not { } host)
        {
            // The common case, and not an error. Most projects have no repository
            // set, and guessing one from a name would eventually post a check to
            // somebody else's repository.
            return PublishOutcome.Skipped("This project is not mapped to a repository.");
        }

        // A check run is GitHub's API: github.com and GitHub Enterprise Server. Other kinds get their
        // own status publishers in TFND-309; until then a repository there is not ours to post to.
        if (!SourceHostApi.PublishesGitHubChecks(host.Kind))
            return PublishOutcome.Skipped($"This project's repository is on {host.Name} ({host.Kind}); checks are published to GitHub and GitHub Enterprise Server hosts only.");
        if (!host.Enabled)
            return PublishOutcome.Skipped($"The {host.Name} source host is disabled on this instance.");
        if (!host.StatusEnabled)
            return PublishOutcome.Skipped($"GitHub checks are not enabled on {host.Name}.");
        if (string.IsNullOrWhiteSpace(host.GitHubAppId)
            || string.IsNullOrWhiteSpace(host.GitHubAppPrivateKeyProtected))
            return PublishOutcome.Skipped($"No GitHub App credentials are configured on {host.Name}.");
        if (string.IsNullOrWhiteSpace(host.ApiBaseUrl))
            return PublishOutcome.Skipped($"{host.Name} has no API address.");

        // Read only for the details link; nothing about publishing is instance-wide any more.
        var instanceUrl = await _db.InstanceSettings.AsNoTracking()
            .Where(s => s.Id == InstanceSettings.SingletonId)
            .Select(s => s.InstanceUrl)
            .SingleOrDefaultAsync(ct);

        string privateKey;
        try
        {
            privateKey = _protector.Unprotect(
                ProviderSecretProtector.GitHubAppPurpose, host.GitHubAppPrivateKeyProtected);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            // The key ring that encrypted it is gone. Loud, because the next
            // symptom is checks silently not appearing on pull requests.
            // The message's first sentence is unchanged since TFND-23: docs/OPERATIONS.md tells operators to
            // alert on it.
            _log.LogError("The GitHub App private key cannot be decrypted. Re-enter it under System > Source hosts > {Host}.", host.Name);
            return PublishOutcome.Failed("The stored GitHub App private key could not be decrypted.");
        }

        var evaluation = await EvaluateAsync(project, commitSha, ct);
        if (evaluation is null)
            return PublishOutcome.Skipped($"No build matching {commitSha} on this project.");

        var check = CheckRunComposer.Compose(
            host.StatusName,
            evaluation.Gates, evaluation.Score, evaluation.Band, evaluation.PolicyName,
            DetailsUrl(instanceUrl, project, commitSha));

        var api = host.ApiBaseUrl;
        try
        {
            var appJwt = GitHubAppTokens.CreateAppJwt(
                host.GitHubAppId, privateKey, _clock.GetUtcNow());

            var token = await InstallationTokenAsync(api, appJwt, repository, ct);
            if (token is null)
                return PublishOutcome.Failed($"This App is not installed on {repository}.");

            await PostCheckAsync(api, token, repository, commitSha, check, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            // GitHub being unreachable must not fail an ingest. The findings
            // are stored; the check is a notification, and a notification that
            // takes the ingest down with it is worse than a missing one.
            _log.LogWarning(ex, "Could not publish a check run to {Repository} on {Host} for {Commit}.",
                repository, host.Name, commitSha);
            return PublishOutcome.Failed("GitHub was unreachable.");
        }

        // Audited as Other, not Risk or Access: publishing a check changes
        // nothing about this instance's posture or who can reach it. It is a
        // record that something left the building.
        _audit.Record(WorkflowActor, "github.check_published", AuditClass.Other,
            ScopeTarget.Project(project.ClientId, project.Id),
            subjectId: project.Id, subjectKind: nameof(Project),
            // github.com's detail is spelled exactly as before TFND-308; any other host is named, since
            // the same owner/name can exist on two servers.
            detail: $"{check.Conclusion} on {(host.IsBuiltIn ? "" : host.Name + ":")}{repository}@{Short(commitSha)}: {check.Title}");

        await _db.SaveChangesAsync(ct);

        return PublishOutcome.Published(check.Conclusion);
    }

    /// <summary>
    /// The principal a published check is recorded under.
    ///
    /// A named non-human actor rather than whoever's token happened to trigger
    /// the ingest. "The instance told GitHub" is a different fact from "Scott
    /// told GitHub", and an audit log that conflated them would be unusable.
    /// </summary>
    private static Principal WorkflowActor { get; } =
        Principal.For(Guid.Empty, "github-app", isAdmin: false, []);

    private async Task<Evaluation?> EvaluateAsync(Project project, string commitSha, CancellationToken ct)
    {
        // The build we were asked about — by commit, so a PR head commit still
        // gets a check (which is exactly where branch protection reads it), not
        // only canonical main builds.
        var currentCvs = await _db.ComponentVersions.AsNoTracking()
            .Where(v => v.ProjectId == project.Id && v.CommitSha == commitSha)
            .Select(v => new { v.Id, v.CreatedAt })
            .ToListAsync(ct);
        if (currentCvs.Count == 0) return null;

        var currentLatest = currentCvs.Max(v => v.CreatedAt);
        var currentCvIds = currentCvs.Select(v => v.Id).ToList();

        // TFND-154: resolve a PRIOR canonical baseline so the delta-aware gates
        // (riskScoreRegression, coverageRegression) actually fire — the previous
        // version evaluated with prior:null, so they always passed here while
        // the dashboard computed a real delta. Prior = the most recent canonical
        // (non-PR main/master) build older than this one, on a different commit.
        // Only a commit with evidence can be the baseline (TFND-299): a usage-only commit
        // is not a build, and comparing against its empty inputs would invent a delta.
        // Dated by its evidence, read as all of its builds — the same rule as the gate.
        var canonical = await _db.ComponentVersions.AsNoTracking()
            .Where(v => v.ProjectId == project.Id
                     && v.CommitSha != commitSha
                     && v.PullRequestRef == null
                     && (v.BranchName == null || v.BranchName == "main" || v.BranchName == "master"))
            .Select(v => new { v.Id, v.CommitSha, v.VersionString, v.CreatedAt, v.TelemetryOnly })
            .ToListAsync(ct);

        var prior = canonical
            .GroupBy(v => v.CommitSha ?? v.VersionString)
            .Where(g => g.Any(v => !v.TelemetryOnly))
            .Select(g => new { Latest = g.Where(v => !v.TelemetryOnly).Max(v => v.CreatedAt), CvIds = g.Select(v => v.Id).ToList() })
            .Where(g => g.Latest < currentLatest)
            .OrderByDescending(g => g.Latest)
            .FirstOrDefault();

        var policy = await _scoring.ForProjectAsync(project.Id, ct);

        var inputs = await _inputs.BuildAsync(currentCvIds, policy.Config, project.Id, ct);
        var result = RiskScorer.Compute(policy.Config, inputs);

        RiskInputs? priorInputs = null;
        double? priorScore = null;
        if (prior is not null)
        {
            priorInputs = await _inputs.BuildAsync(prior.CvIds, policy.Config, project.Id, ct);
            priorScore = Math.Round(RiskScorer.Compute(policy.Config, priorInputs).Score, 1);
        }

        var gates = GateEvaluator.Evaluate(
            project.GatesConfig ?? ProjectGatesDefaults.Empty(),
            inputs, result.Score, priorInputs, priorScore);

        return new Evaluation(gates, Math.Round(result.Score, 1), result.Band, policy.Name);
    }

    private async Task<string?> InstallationTokenAsync(
        string api, string appJwt, string repository, CancellationToken ct)
    {
        // Resolved per REPOSITORY rather than stored: an App can be installed on
        // many orgs, installations come and go, and a cached id becomes wrong
        // the first time somebody reinstalls.
        using var lookup = new HttpRequestMessage(HttpMethod.Get, SourceHostApi.Resolve(api, $"repos/{repository}/installation"));
        Prepare(lookup, appJwt, bearer: true);

        using var lookupResponse = await _http.SendAsync(lookup, ct);
        if (!lookupResponse.IsSuccessStatusCode) return null;

        var installation = await lookupResponse.Content.ReadFromJsonAsync<JsonElement>(ct);
        var installationId = installation.GetProperty("id").GetInt64();

        using var mint = new HttpRequestMessage(
            HttpMethod.Post, SourceHostApi.Resolve(api, $"app/installations/{installationId}/access_tokens"));
        Prepare(mint, appJwt, bearer: true);

        using var mintResponse = await _http.SendAsync(mint, ct);
        mintResponse.EnsureSuccessStatusCode();

        var minted = await mintResponse.Content.ReadFromJsonAsync<JsonElement>(ct);
        return minted.GetProperty("token").GetString();
    }

    private async Task PostCheckAsync(
        string api, string token, string repository, string commitSha, CheckRun check, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, SourceHostApi.Resolve(api, $"repos/{repository}/check-runs"))
        {
            Content = JsonContent.Create(new Dictionary<string, object?>
            {
                ["name"] = check.Name,
                ["head_sha"] = commitSha,
                ["status"] = "completed",
                ["conclusion"] = check.Conclusion,
                ["completed_at"] = _clock.GetUtcNow(),
                ["details_url"] = check.DetailsUrl,
                ["output"] = new Dictionary<string, object?>
                {
                    ["title"] = check.Title,
                    ["summary"] = check.Summary,
                },
            }),
        };

        Prepare(request, token, bearer: false);

        using var response = await _http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    private static void Prepare(HttpRequestMessage request, string token, bool bearer)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue(bearer ? "Bearer" : "token", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        // GitHub rejects requests without a UA, and pins behaviour to an API
        // version header — omitting it means a future GitHub change alters what
        // this code does without the code changing.
        request.Headers.UserAgent.ParseAdd("tamp.findings");
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
    }

    /// <summary>
    /// Where the check's "Details" link points.
    ///
    /// Null when this instance does not know its own URL, which is honest: a
    /// link built from a guess lands the reader on a host that does not answer,
    /// and a broken link on a pull request is worse than none.
    /// </summary>
    private static string? DetailsUrl(string? instanceUrl, Project project, string commitSha) =>
        string.IsNullOrWhiteSpace(instanceUrl) || project.Client is null
            ? null
            : $"{instanceUrl.TrimEnd('/')}/c/{Uri.EscapeDataString(project.Client.Name)}"
              + $"/p/{Uri.EscapeDataString(project.Name)}/build/{Uri.EscapeDataString(commitSha)}";

    private static string Short(string sha) => sha.Length <= 12 ? sha : sha[..12];

    private sealed record Evaluation(GateEvaluation Gates, double Score, string Band, string PolicyName);
}

/// <summary>
/// What a publish attempt did.
///
/// Skipped and Failed are distinguished because they mean opposite things to an
/// operator: skipped is configuration, failed is something to fix.
/// </summary>
public sealed record PublishOutcome(bool Success, string? Conclusion, string? Reason)
{
    public static PublishOutcome Published(string conclusion) => new(true, conclusion, null);
    public static PublishOutcome Skipped(string reason) => new(false, null, reason);
    public static PublishOutcome Failed(string reason) => new(false, null, reason);
}
