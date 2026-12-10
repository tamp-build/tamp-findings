using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Npgsql;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// Keeps each project's stored <see cref="StoredProjectStatus"/> in step with what
/// <c>GET /projects/{id}/build-evaluation</c> would answer right now (TFND-304).
///
/// There is ONE derivation. <see cref="EvaluateAsync"/> calls
/// <see cref="GateDecisionService.ForLatestAsync"/> — the service build-evaluation and the CLI gate
/// share — and only copies its answer into a row. Nothing here scores, resolves a policy or
/// evaluates a gate itself; a second copy of that logic is the "9 gates enabled" bug class.
///
/// Who calls what:
/// <list type="bullet">
///   <item><see cref="ProjectChangedAsync"/> — a writer that changed ONE project's inputs (evidence,
///   its gates, archetype, dispositions, a suppression or VEX statement scoped to it). Recomputes
///   synchronously, in the writer's request: one project is ~50 ms.</item>
///   <item><see cref="ClientChanged"/> / <see cref="EverythingChanged"/> — a writer whose change
///   reaches many projects (a client's policy, a template, a scoring policy, a licence resolution,
///   a feed sync). Queued for the background refresh worker, never done inline.</item>
///   <item><see cref="RefreshAsync"/> — the worker and the portfolio's lazy fill.</item>
/// </list>
///
/// The guarantee does not rest on every writer remembering to call: a configuration change is
/// also caught at READ time by <see cref="ProjectStatusFingerprints"/>, and the worker re-derives
/// every row on a schedule, which is the only thing that can catch a verdict that moves with the
/// clock alone (SBOM age, POA&amp;M due dates).
/// </summary>
public sealed class ProjectStatusService(
    FindingsDbContext db,
    GateDecisionService decisions,
    ProjectStatusFingerprints fingerprints,
    ProjectStatusRefreshQueue queue,
    ILogger<ProjectStatusService> log)
{
    /// <summary>
    /// Evaluate a project exactly as build-evaluation does, WITHOUT storing it. Null when the
    /// project does not exist.
    /// </summary>
    public async Task<StoredProjectStatus?> EvaluateAsync(Guid projectId, CancellationToken ct = default)
    {
        // Both taken BEFORE the evaluation reads anything: a configuration change that lands
        // mid-evaluation then leaves an OLD fingerprint on the row (so the next reader re-derives
        // it) and an early ComputedAt (so a refresh that started later wins the upsert).
        var startedAt = DateTimeOffset.UtcNow;
        var fingerprint = (await fingerprints.ForProjectsAsync([projectId], ct)).GetValueOrDefault(projectId);

        var (status, r) = await decisions.ForLatestAsync(projectId, ct);
        if (status == GateDecisionStatus.ProjectNotFound) return null;

        var row = new StoredProjectStatus
        {
            ProjectId = projectId,
            InputsFingerprint = fingerprint ?? "",
            ComputedAt = startedAt,
        };
        if (status != GateDecisionStatus.Ok || r is null)
        {
            row.Verdict = ProjectStatusVerdict.NoBuilds;
            return row;
        }

        var results = r.Evaluation.Results;
        row.Verdict = r.Evaluation.Blocking > 0 ? ProjectStatusVerdict.Blocked : ProjectStatusVerdict.Clear;
        row.ComponentVersionId = r.CurrentHeadBuildId;
        row.CommitSha = r.Current.CommitSha;
        row.VersionString = r.Current.VersionString;
        row.LastBuildAt = r.Current.LatestCreatedAt;
        row.Score = r.CurrentScore;
        row.Band = r.CurrentBand;
        row.PriorScore = r.PriorScore;
        row.DeltaPoints = r.Evaluation.DeltaPoints;
        row.Gates = results.Select(g => new ProjectStatusGate
        {
            Key = g.Key, Enabled = g.Enabled, Verdict = g.Verdict.ToString(), Blocks = g.Blocks,
            Observed = g.Observed, Threshold = g.Threshold, Reason = g.Reason,
            ObservedIsProducerText = g.ObservedIsProducerText,
        }).ToList();
        row.BlockingGateKeys = results.Where(g => g.Blocks).Select(g => g.Key).ToList();
        row.PolicyId = r.PolicyId == Guid.Empty ? null : r.PolicyId;
        row.PolicyName = r.PolicyName;
        return row;
    }

    /// <summary>
    /// Store a row, unless a refresh that STARTED later already stored one. Returns false when the
    /// row was not written (a newer one won, or the project was deleted meanwhile).
    ///
    /// An upsert in SQL rather than through the change tracker, for two reasons: the
    /// <c>ComputedAt</c> comparison makes "newest evaluation wins" atomic, and a writer's hook runs
    /// on the writer's own scoped context, whose pending changes a SaveChanges here would flush.
    /// </summary>
    public async Task<bool> StoreAsync(StoredProjectStatus row, CancellationToken ct = default)
    {
        var gates = JsonSerializer.Serialize(row.Gates);
        var blocking = JsonSerializer.Serialize(row.BlockingGateKeys);
        var verdict = row.Verdict.ToString();
        try
        {
            var n = await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "ProjectStatuses" (
                    "ProjectId", "Verdict", "ComponentVersionId", "CommitSha", "VersionString", "LastBuildAt",
                    "Score", "Band", "PriorScore", "DeltaPoints", "Gates", "BlockingGateKeys",
                    "PolicyId", "PolicyName", "InputsFingerprint", "ComputedAt")
                VALUES (
                    {row.ProjectId}, {verdict}, {row.ComponentVersionId}, {row.CommitSha}, {row.VersionString}, {row.LastBuildAt},
                    {row.Score}, {row.Band}, {row.PriorScore}, {row.DeltaPoints}, CAST({gates} AS jsonb), CAST({blocking} AS jsonb),
                    {row.PolicyId}, {row.PolicyName}, {row.InputsFingerprint}, {row.ComputedAt})
                ON CONFLICT ("ProjectId") DO UPDATE SET
                    "Verdict" = EXCLUDED."Verdict",
                    "ComponentVersionId" = EXCLUDED."ComponentVersionId",
                    "CommitSha" = EXCLUDED."CommitSha",
                    "VersionString" = EXCLUDED."VersionString",
                    "LastBuildAt" = EXCLUDED."LastBuildAt",
                    "Score" = EXCLUDED."Score",
                    "Band" = EXCLUDED."Band",
                    "PriorScore" = EXCLUDED."PriorScore",
                    "DeltaPoints" = EXCLUDED."DeltaPoints",
                    "Gates" = EXCLUDED."Gates",
                    "BlockingGateKeys" = EXCLUDED."BlockingGateKeys",
                    "PolicyId" = EXCLUDED."PolicyId",
                    "PolicyName" = EXCLUDED."PolicyName",
                    "InputsFingerprint" = EXCLUDED."InputsFingerprint",
                    "ComputedAt" = EXCLUDED."ComputedAt"
                WHERE "ProjectStatuses"."ComputedAt" <= EXCLUDED."ComputedAt"
                """, ct);
            return n > 0;
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.ForeignKeyViolation)
        {
            // The project was deleted between the evaluation and the write. Nothing to store.
            return false;
        }
    }

    /// <summary>Evaluate and store. Throws on failure — for the worker and the portfolio, which
    /// handle it; a writer calls <see cref="ProjectChangedAsync"/> instead.</summary>
    public async Task<StoredProjectStatus?> RefreshAsync(Guid projectId, CancellationToken ct = default)
    {
        var row = await EvaluateAsync(projectId, ct);
        if (row is not null) await StoreAsync(row, ct);
        return row;
    }

    /// <summary>
    /// The writer hook: this project's inputs just changed and are committed — re-derive its
    /// status now.
    ///
    /// Never fails the caller's write. The write it follows is already committed, and failing the
    /// request would only make the client retry a write that succeeded. Instead a failure marks
    /// the row stale — a blank fingerprint, which every reader treats as "re-evaluate" — and
    /// queues a background retry, so the row cannot keep presenting the pre-write verdict as
    /// current.
    /// </summary>
    public async Task ProjectChangedAsync(Guid projectId, CancellationToken ct = default)
    {
        try
        {
            await RefreshAsync(projectId, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            queue.Project(projectId);
            throw;
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Project status refresh failed for {ProjectId}; marked stale and queued.", projectId);
            await MarkStaleAsync([projectId]);
            queue.Project(projectId);
        }
    }

    /// <summary>Several projects' inputs changed (a suppression or VEX statement reaching more
    /// than one). Synchronous when few, queued otherwise.</summary>
    public async Task ProjectsChangedAsync(IReadOnlyCollection<Guid> projectIds, CancellationToken ct = default)
    {
        if (projectIds.Count > InlineLimit)
        {
            foreach (var id in projectIds) queue.Project(id);
            return;
        }
        foreach (var id in projectIds.Distinct()) await ProjectChangedAsync(id, ct);
    }

    /// <summary>How many projects a writer refreshes inline before it hands the rest to the
    /// worker: a handful of ~50 ms evaluations is fine in a request, an estate is not.</summary>
    public const int InlineLimit = 5;

    /// <summary>Every project under a client may have moved (its policy, layer, template or
    /// framework). Queued for the worker; the read-time fingerprint covers the gap meanwhile.</summary>
    public void ClientChanged(Guid clientId) => queue.Client(clientId);

    /// <summary>This project's scoring policy NAME changed (assigned or forked): the inline
    /// refresh has already re-derived the row, but its trend reads snapshots by policy name and
    /// has none under the new one yet. The worker's pass backfills them, off the request.</summary>
    public void PolicyRenamed(Guid projectId) => queue.Project(projectId);

    /// <summary>An estate-wide input changed — a scoring policy, a template, an archetype
    /// definition, a licence resolution, the KEV or malicious-package feed, the control catalog.
    /// Queued for the worker.</summary>
    public void EverythingChanged() => queue.All();

    /// <summary>Blank the fingerprint so the next reader re-evaluates. Best effort: when the
    /// database is the thing failing, this fails too, and the queued retry is what remains.</summary>
    private async Task MarkStaleAsync(Guid[] projectIds)
    {
        try
        {
            await db.ProjectStatuses.Where(s => projectIds.Contains(s.ProjectId))
                .ExecuteUpdateAsync(u => u.SetProperty(s => s.InputsFingerprint, ""), CancellationToken.None);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Could not mark project status stale.");
        }
    }

    /// <summary>The stored gate results as the domain <see cref="GateEvaluation"/> the evaluator
    /// produced. Null for a project with no build — the evaluator never ran.</summary>
    public static GateEvaluation? Evaluation(StoredProjectStatus row) =>
        row.Verdict == ProjectStatusVerdict.NoBuilds
            ? null
            : new GateEvaluation(row.Score ?? 0, row.PriorScore, row.DeltaPoints,
                row.Gates.Select(g => new GateResult(
                    g.Key, g.Enabled,
                    Enum.TryParse<GateVerdict>(g.Verdict, out var v) ? v : GateVerdict.Error,
                    g.Observed, g.Threshold, g.Reason, g.ObservedIsProducerText)).ToArray());
}

/// <summary>
/// The configuration half of what a project's verdict depends on, hashed (TFND-304).
///
/// Computed the same way when a status is stored and when it is read, so a reader can tell that
/// a row predates a configuration change even if the writer that made the change never called
/// <see cref="ProjectStatusService"/>. That is the point: "every writer hooks the refresh" is a
/// guarantee kept only by prose, and this is the code that keeps it for configuration.
///
/// Deliberately a SUPERSET of the resolution, not a copy of it. It hashes every row that COULD
/// apply — the project's, client's and template's policy assignments, every scoring policy any of
/// them names plus the default, every archetype definition — rather than re-deciding which one
/// does, so there is no second resolver here to drift from <see cref="ScoringPolicyResolver"/>
/// and <see cref="Policy.PolicyResolver"/>. The cost of the superset is an occasional needless
/// re-evaluation (the default policy is edited while this project has its own), never a missed one.
///
/// Evidence (findings, SBOMs, suppressions, VEX, licence resolutions, feeds) is NOT here — it is
/// far too large to hash per read. Its writers call the service, and the worker sweeps.
/// </summary>
public sealed class ProjectStatusFingerprints(FindingsDbContext db)
{
    /// <summary>Bumped when the set of hashed inputs changes, so every stored row re-derives once.</summary>
    private const string Version = "1";

    public async Task<IReadOnlyDictionary<Guid, string>> ForProjectsAsync(
        IReadOnlyCollection<Guid> projectIds, CancellationToken ct = default)
    {
        if (projectIds.Count == 0) return new Dictionary<Guid, string>();
        var ids = projectIds.Distinct().ToArray();

        var projects = await db.Projects.AsNoTracking()
            .Where(p => ids.Contains(p.Id))
            .Select(p => new { p.Id, p.ClientId, p.RiskPolicyId, p.Archetype, p.GatesConfig, p.PolicyLayer })
            .ToListAsync(ct);
        var clientIds = projects.Select(p => p.ClientId).Distinct().ToArray();
        var clients = await db.Clients.AsNoTracking()
            .Where(c => clientIds.Contains(c.Id))
            .Select(c => new { c.Id, c.RiskPolicyId, c.PolicyTemplateId, c.FrameworkId, c.PolicyLayer })
            .ToDictionaryAsync(c => c.Id, ct);
        var templateIds = clients.Values.Where(c => c.PolicyTemplateId is not null)
            .Select(c => c.PolicyTemplateId!.Value).Distinct().ToArray();
        var templates = await db.PolicyTemplates.AsNoTracking()
            .Where(t => templateIds.Contains(t.Id))
            .Select(t => new { t.Id, t.Version, t.RiskPolicyId, t.Layer })
            .ToDictionaryAsync(t => t.Id, ct);
        var archetypes = await db.ArchetypeDefinitions.AsNoTracking()
            .OrderBy(a => a.Archetype)
            .Select(a => new { a.Archetype, a.Version, a.Layer })
            .ToListAsync(ct);
        var policies = await db.RiskPolicies.AsNoTracking()
            .Select(p => new { p.Id, p.Name, p.IsDefault, p.Config })
            .ToListAsync(ct);

        var policyPart = policies.ToDictionary(p => p.Id, p => $"{p.Id}|{p.Name}|{p.IsDefault}|{Hash(p.Config)}");
        string Policy(Guid? id) => id is not { } x ? "-" : policyPart.GetValueOrDefault(x, $"{x}|missing");
        var defaults = string.Join(",", policies.Where(p => p.IsDefault).OrderBy(p => p.Id).Select(p => policyPart[p.Id]));
        var archetypePart = Hash(archetypes);
        var clientPart = clients.ToDictionary(kv => kv.Key, kv =>
        {
            var c = kv.Value;
            var t = c.PolicyTemplateId is { } tid ? templates.GetValueOrDefault(tid) : null;
            return string.Join("§",
                c.Id, c.RiskPolicyId, c.PolicyTemplateId, c.FrameworkId, Hash(c.PolicyLayer), Policy(c.RiskPolicyId),
                t is null ? "-" : $"{t.Id}|{t.Version}|{t.RiskPolicyId}|{Hash(t.Layer)}|{Policy(t.RiskPolicyId)}");
        });

        return projects.ToDictionary(p => p.Id, p => Sha(string.Join("¶",
            Version, p.Id, p.RiskPolicyId, p.Archetype, Hash(p.GatesConfig), Hash(p.PolicyLayer), Policy(p.RiskPolicyId),
            clientPart.GetValueOrDefault(p.ClientId, "-"), archetypePart, defaults)));
    }

    private static string Hash(object? value) =>
        value is null ? "-" : Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value)));

    private static string Sha(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
}

/// <summary>
/// The background half of the status refresh: which projects writers have asked the worker to
/// re-derive (TFND-304). A singleton the scoped writers enqueue into and the
/// <c>ProjectStatusRefreshWorker</c> drains. Requests coalesce — a hundred licence resolutions
/// in a minute are one sweep, not a hundred.
/// </summary>
public sealed class ProjectStatusRefreshQueue
{
    private readonly object _gate = new();
    private readonly HashSet<Guid> _projects = [];
    private readonly HashSet<Guid> _clients = [];
    private bool _all;
    private readonly SemaphoreSlim _signal = new(0, 1);

    public void Project(Guid projectId) { lock (_gate) _projects.Add(projectId); Signal(); }
    public void Client(Guid clientId) { lock (_gate) _clients.Add(clientId); Signal(); }
    public void All() { lock (_gate) _all = true; Signal(); }

    /// <summary>Wait until something is queued or the timeout passes. True when signalled.</summary>
    public Task<bool> WaitAsync(TimeSpan timeout, CancellationToken ct) => _signal.WaitAsync(timeout, ct);

    /// <summary>Take everything queued so far.</summary>
    public ProjectStatusRefreshRequest Drain()
    {
        lock (_gate)
        {
            var request = new ProjectStatusRefreshRequest(_all, _projects.ToArray(), _clients.ToArray());
            _all = false;
            _projects.Clear();
            _clients.Clear();
            return request;
        }
    }

    private void Signal()
    {
        // Binary: one pending wake-up is enough, the drain takes everything.
        lock (_gate)
            if (_signal.CurrentCount == 0) _signal.Release();
    }
}

/// <summary>What to re-derive: everything, or these projects and every project of these clients.</summary>
public sealed record ProjectStatusRefreshRequest(bool All, IReadOnlyList<Guid> Projects, IReadOnlyList<Guid> Clients)
{
    public static readonly ProjectStatusRefreshRequest Everything = new(true, [], []);
    public bool IsEmpty => !All && Projects.Count == 0 && Clients.Count == 0;
}
