using System.Net;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.GitHub;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// Writing a commit status back to a Forgejo/Gitea, GitLab, Azure DevOps or Bitbucket Data Center host
/// (TFND-309, phase 3 of TFND-306) — what GitHubCheckPublisher does for the GitHub kinds, with a plain
/// status in place of a check run.
///
/// One path for all four kinds. The kind's <see cref="ICommitStatusPublisher"/> only spells the request;
/// everything that decides WHETHER to send, and what happens when the server says no, is here once:
/// <list type="number">
/// <item>The project is mapped to a repository on an enabled host of a status kind, whose StatusEnabled
/// switch is on and which holds a token and an API address. Anything short of that is
/// <see cref="PublishOutcome.Skipped"/> with the reason — configuration, not a fault.</item>
/// <item>The verdict comes from <see cref="BuildEvaluator"/>, the evaluation the GitHub check uses, and the
/// payload from <see cref="CommitStatusComposer"/>; the target link is the check run's Details link.</item>
/// <item>The token is decrypted from the SAME host row as the API address it is sent to, so one server's
/// token can never be presented to another.</item>
/// <item>Every outcome that sent something, or should have and could not, is logged and audited
/// (<see cref="AuditClass.Other"/>, as a published check is): a 401, a 404, a timeout or an unreachable
/// server is <see cref="PublishOutcome.Failed"/>, written down, and never thrown — the caller is the
/// out-of-band check queue, and a status is a notification, never a reason to lose an ingest.</item>
/// </list>
///
/// TLS: the HttpClient is the platform's default handler, so a git server behind a private CA is trusted
/// through the container's trust store and nowhere else. There is deliberately no "skip verification"
/// switch: a status token sent to an unverified peer is a token handed to whoever answered.
/// </summary>
public sealed class CommitStatusService
{
    private readonly FindingsDbContext _db;
    private readonly RiskInputsBuilder _inputs;
    private readonly ScoringPolicyResolver _scoring;
    private readonly ProviderSecretProtector _protector;
    private readonly AuditLog _audit;
    private readonly HttpClient _http;
    private readonly ILogger<CommitStatusService> _log;

    /// <summary>How much of a refusal's body goes into the log: enough for GitLab's or Bitbucket's error text.</summary>
    internal const int ResponseSnippet = 300;

    public CommitStatusService(
        FindingsDbContext db, RiskInputsBuilder inputs, ScoringPolicyResolver scoring,
        ProviderSecretProtector protector, AuditLog audit, HttpClient http, ILogger<CommitStatusService> log)
    {
        _db = db;
        _inputs = inputs;
        _scoring = scoring;
        _protector = protector;
        _audit = audit;
        _http = http;
        _log = log;
    }

    /// <summary>
    /// The principal a status is recorded under: the instance, as itself — never whoever's token triggered
    /// the ingest. The GitHub path records "github-app" for the same reason.
    /// </summary>
    private static Principal WorkflowActor { get; } =
        Principal.For(Guid.Empty, "source-host-status", isAdmin: false, []);

    public async Task<PublishOutcome> PublishAsync(Guid projectId, string commitSha, CancellationToken ct = default)
    {
        var project = await _db.Projects.AsNoTracking()
            .Include(p => p.Client)
            .Include(p => p.SourceHost)
            .SingleOrDefaultAsync(p => p.Id == projectId, ct);

        if (project?.RepoPath is not { Length: > 0 } repository || project.SourceHost is not { } host)
            return PublishOutcome.Skipped("This project is not mapped to a repository.");

        if (CommitStatusPublishers.For(host.Kind) is not { } publisher)
            return PublishOutcome.Skipped($"This project's repository is on {host.Name} ({host.Kind}), which takes no commit status.");
        if (!host.Enabled)
            return PublishOutcome.Skipped($"The {host.Name} source host is disabled on this instance.");
        if (!host.StatusEnabled)
            return PublishOutcome.Skipped($"Commit statuses are not enabled on {host.Name}.");
        if (string.IsNullOrWhiteSpace(host.StatusCredentialProtected))
            return PublishOutcome.Skipped($"No status token is stored on {host.Name}.");
        if (string.IsNullOrWhiteSpace(host.ApiBaseUrl))
            return PublishOutcome.Skipped($"{host.Name} has no API address.");
        // The settings screen holds a repository path to its kind's shape; this guards a row edited behind
        // its back, because a malformed path is a status posted to somebody else's repository.
        if (!new SourceRepository(host.ToSettings(), repository).IsAddressable)
            return PublishOutcome.Skipped($"\"{repository}\" is not a {host.Kind} repository path.");

        var where = $"{host.Name}:{repository}@{Short(commitSha)}";

        string token;
        try
        {
            token = _protector.Unprotect(ProviderSecretProtector.StatusTokenPurpose, host.StatusCredentialProtected);
        }
        catch (CryptographicException)
        {
            // The key ring that sealed it is gone. Loud, for the same reason as the GitHub App key: the next
            // symptom is statuses silently not appearing. docs/OPERATIONS.md says to alert on this line.
            _log.LogError("The status token for {Host} cannot be decrypted. Re-enter it under System > Source hosts > {Host}.",
                host.Name, host.Name);
            return await FailedAsync(project, where, "The stored status token could not be decrypted.", ct);
        }

        var instanceUrl = await _db.InstanceSettings.AsNoTracking()
            .Where(s => s.Id == InstanceSettings.SingletonId)
            .Select(s => s.InstanceUrl)
            .SingleOrDefaultAsync(ct);

        var evaluation = await BuildEvaluator.EvaluateAsync(_db, _inputs, _scoring, project, commitSha, ct);
        if (evaluation is null)
            return PublishOutcome.Skipped($"No build matching {commitSha} on this project.");

        var status = CommitStatusComposer.Compose(
            host.StatusName, evaluation.Gates, evaluation.Score, evaluation.Band, evaluation.PolicyName,
            BuildEvaluator.DetailsUrl(instanceUrl, project, commitSha));

        if (publisher.CannotSend(status) is { } cannot)
        {
            _log.LogWarning("No commit status sent to {Where}: {Reason}", where, cannot);
            return await FailedAsync(project, where, cannot, ct);
        }

        var state = publisher.State(status.Verdict);
        try
        {
            using var request = publisher.CreateRequest(
                new CommitStatusTarget(host.ApiBaseUrl, repository, commitSha, token), status);
            using var response = await _http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
            {
                // The server's own words go to the log (GitLab and Bitbucket say exactly what they disliked);
                // the audit gets the status code, which is what an operator needs to know where to look.
                var body = await SnippetAsync(response, ct);
                var answered = $"{host.Name} answered {(int)response.StatusCode} {response.ReasonPhrase}".TrimEnd();
                _log.LogWarning("Commit status to {Where} refused: {Status} {Body}", where, (int)response.StatusCode, body);
                return await FailedAsync(project, where, answered + Hint(response.StatusCode), ct);
            }
        }
        catch (HttpRequestException ex)
        {
            _log.LogWarning(ex, "Could not publish a commit status to {Where}.", where);
            return await FailedAsync(project, where, $"{host.Name} was unreachable: {ex.Message}", ct);
        }
        catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
        {
            // The HttpClient's own timeout, not a shutdown: a shutdown rethrows to the worker.
            _log.LogWarning(ex, "Publishing a commit status to {Where} timed out.", where);
            return await FailedAsync(project, where, $"{host.Name} did not answer in time.", ct);
        }

        _audit.Record(WorkflowActor, AuditActions.CommitStatusPublished, AuditClass.Other,
            ScopeTarget.Project(project.ClientId, project.Id),
            subjectId: project.Id, subjectKind: nameof(Project),
            detail: $"{state} on {where}: {status.Description}");
        await _db.SaveChangesAsync(ct);

        return PublishOutcome.Published(state);
    }

    private async Task<PublishOutcome> FailedAsync(Project project, string where, string reason, CancellationToken ct)
    {
        _audit.Record(WorkflowActor, AuditActions.CommitStatusFailed, AuditClass.Other,
            ScopeTarget.Project(project.ClientId, project.Id),
            subjectId: project.Id, subjectKind: nameof(Project),
            detail: $"{where}: {reason}");
        await _db.SaveChangesAsync(ct);
        return PublishOutcome.Failed(reason);
    }

    // What to check first, by the answer every one of the four gives for it.
    private static string Hint(HttpStatusCode code) => code switch
    {
        HttpStatusCode.Unauthorized => " — the status token was refused; it may be expired or revoked.",
        HttpStatusCode.Forbidden => " — the status token lacks the scope or role to write a status (see docs/OPERATIONS.md).",
        HttpStatusCode.NotFound => " — the repository or commit was not found, or the token cannot see the repository.",
        _ => "",
    };

    private static async Task<string> SnippetAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            var text = await response.Content.ReadAsStringAsync(ct);
            return text.Length <= ResponseSnippet ? text : text[..ResponseSnippet] + "…";
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return "";
        }
    }

    private static string Short(string sha) => sha.Length <= 12 ? sha : sha[..12];
}
