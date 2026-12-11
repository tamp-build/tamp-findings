using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Compliance;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Mcp;

/// <summary>
/// Everything an agent can read, and nothing else (TFND-12 / F11.3).
///
/// One class rather than letting the tool layer reach into the ordinary
/// queries, for one reason: every method here starts by resolving the token's
/// scope to a concrete set of project ids and then filters on it. If the tool
/// layer could call <c>FindingsExplorerQuery</c> directly it would be passing a
/// projectId the agent supplied, and the scoping rule would hold only as long
/// as every future tool remembered to check — which is to say, not for long.
///
/// Reads only, and still reads only. The agent surface has grown two narrow
/// writes since — creating a project (TFND-250) and tightening a gate
/// (TFND-252) — and they live in their own services precisely so this sentence
/// stays true of this class. A write path added here would make the comment
/// above it false, and the comment is the thing keeping the scoping argument
/// honest.
///
/// Neither of those writes touches evidence, which is the line that matters: an
/// agent that can file a suppression can retire a finding it was asked to fix,
/// and the whole value of this product is that the evidence is not negotiable.
/// </summary>
public sealed class AgentReadService
{
    private readonly FindingsDbContext _db;
    private readonly AgentScope _scope;
    private readonly GateDecisionService _gates;
    private readonly Projects.ProjectHubQuery _hub;
    private readonly Compliance.ControlDispositionQuery _dispositions;
    private readonly Compliance.ConformanceQuery _conformance;
    private readonly Poam.PoamQuery _poams;
    private readonly CategoryFindingsQuery _categories;
    private readonly Policy.PolicyResolver _policy;
    private readonly EnforcementResolver _enforcement;
    private readonly InstanceEnforcementPolicy _lock;

    // Many dependencies, because "everything an agent can read" is genuinely
    // broad. What used to be the argument for keeping them here — that this is
    // the one place a token's scope is applied — now lives in AgentScope, which
    // the write services share. That is the structure the argument asked for;
    // a private method on one of three services was not.
    public AgentReadService(
        FindingsDbContext db,
        AgentScope scope,
        GateDecisionService gates,
        Projects.ProjectHubQuery hub,
        Compliance.ControlDispositionQuery dispositions,
        Compliance.ConformanceQuery conformance,
        Poam.PoamQuery poams,
        CategoryFindingsQuery categories,
        Policy.PolicyResolver policy,
        EnforcementResolver enforcement,
        InstanceEnforcementPolicy enforcementLock)
    {
        _db = db;
        _scope = scope;
        _gates = gates;
        _hub = hub;
        _dispositions = dispositions;
        _conformance = conformance;
        _poams = poams;
        _categories = categories;
        _policy = policy;
        _enforcement = enforcement;
        _lock = enforcementLock;
    }

    /// <summary>
    /// The projects this identity may see, as the hierarchy the agent should
    /// reason about.
    ///
    /// Returned rather than assumed, because an agent given a client-scoped
    /// token has no other way to learn what projects exist — and guessing names
    /// at the other tools would just be a slower way to be told no.
    /// </summary>
    public async Task<IReadOnlyList<AgentScopeNode>> ScopeAsync(
        AgentIdentity agent, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return [];

        var rows = await Visible(agent)
            .Select(p => new { p.Id, ProjectName = p.Name, ClientName = p.Client!.Name })
            .ToArrayAsync(ct);

        return rows
            .Select(r => new AgentScopeNode(r.ClientName, r.Id, r.ProjectName))
            .OrderBy(p => p.Client, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Project, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// Open findings across the agent's scope, worst first.
    ///
    /// Capped, and the cap is REPORTED. An agent that silently receives the
    /// first 200 of 5,000 findings will confidently tell someone the codebase
    /// has 200 problems, and that answer is worse than no answer — it is a
    /// wrong number carrying this product's name.
    /// </summary>
    public async Task<AgentFindingsPage> FindingsAsync(
        AgentIdentity agent, AgentFindingsFilter filter, CancellationToken ct = default)
    {
        if (Denied(agent) is { } reason) return AgentFindingsPage.Refused(reason);

        var projects = await VisibleIdsAsync(agent, ct);
        if (projects.Count == 0) return AgentFindingsPage.Empty;

        var query =
            from f in _db.Findings.AsNoTracking()
            join cv in _db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where projects.Contains(cv.ProjectId) && f.Status == FindingStatus.Open
            select new { f, cv };

        // One build per project, unless the caller named a commit (TFND-243).
        //
        // Findings are per-build rows and the auto-close sweep only touches the
        // build being ingested, so a finding that survives leaves an Open row
        // behind on every build it ever appeared on. Unscoped, this query
        // returned all of them: a project with six builds and ten persistent
        // findings answered "sixty open findings", repeated the same problem
        // under six different ids, and reported a total the tool description
        // tells the agent to trust.
        //
        // The latest CANONICAL build is the default because it is the build the
        // gate judges — an agent whose finding list and whose verdict described
        // different commits would be reconciling them by hand, wrongly.
        if (filter.CommitSha is not { Length: > 0 })
        {
            var heads = await CanonicalHeadsAsync(projects, ct);

            // A project with no canonical build contributes nothing rather than
            // falling back to a PR build. "Nothing is open on main" is true;
            // "here are findings from an unmerged branch" is a different claim.
            query = query.Where(r => heads.Contains(r.cv.Id));
        }

        if (filter.Severity is { } minimum)
            query = query.Where(r => r.f.Severity >= minimum);

        if (filter.Scanner is { } scanner)
            query = query.Where(r => r.f.Scanner == scanner);

        if (filter.CommitSha is { Length: > 0 } sha)
            query = query.Where(r => r.cv.CommitSha == sha);

        if (filter.PathContains is { Length: > 0 } fragment)
            query = query.Where(r => r.f.FilePath != null && r.f.FilePath.Contains(fragment));

        // Counted before the take, so the cap can say what it cut. One extra
        // round trip is a fair price for not lying about the total.
        var total = await query.CountAsync(ct);

        var take = Math.Clamp(filter.Limit ?? 100, 1, 500);

        var picked = await query
            .OrderByDescending(r => r.f.Severity)
            .ThenBy(r => r.f.FilePath)
            .ThenBy(r => r.f.Line)
            .Take(take)
            .Select(r => new
            {
                r.f.Id, r.f.Scanner, r.f.RuleId, r.f.Severity, r.f.Title,
                r.f.FilePath, r.f.Line, r.f.Purl, r.f.FirstSeen, r.f.Hash,
                r.cv.ProjectId,
                Commit = r.cv.CommitSha ?? r.cv.VersionString,
            })
            .ToArrayAsync(ct);

        // The temporal signals (TFND-237), for the page actually returned
        // rather than for the whole project — two bounded queries keyed on the
        // hashes in hand, not a per-row lookup.
        var hashes = picked.Select(r => r.Hash).Distinct().ToArray();
        var projectIds = picked.Select(r => r.ProjectId).Distinct().ToArray();

        // Real age: the earliest any build of the project saw this identity.
        // FirstSeen on the row is only when THIS build saw it, because ingest
        // keys findings per (build, scanner) — so a year-old finding looks
        // newly born on every build it survives.
        var ages = hashes.Length == 0
            ? []
            : await (
                from f in _db.Findings.AsNoTracking()
                join cv in _db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
                where projectIds.Contains(cv.ProjectId) && hashes.Contains(f.Hash)
                group f by new { cv.ProjectId, f.Hash } into g
                select new { g.Key.ProjectId, g.Key.Hash, Earliest = g.Min(f => f.FirstSeen) })
                .ToArrayAsync(ct);

        var earliest = ages.ToDictionary(a => (a.ProjectId, a.Hash), a => a.Earliest);

        // Attribution: which hashes the PREVIOUS canonical build of each project
        // carried. Present now and absent there means the change under review
        // introduced it.
        var introduced = new Dictionary<Guid, HashSet<string>?>();
        foreach (var projectId in projectIds)
        {
            // Anchored on the commit actually being examined. Asking about a
            // historical commit and attributing against the HEAD's predecessor
            // would compare a build with itself and answer false for every row
            // — a meaningless answer that reads like a real one.
            var examined = picked
                .Where(r => r.ProjectId == projectId)
                .Select(r => r.Commit)
                .FirstOrDefault();

            introduced[projectId] = await PriorBuildHashesAsync(projectId, examined, ct);
        }

        var rows = picked
            .Select(r => new AgentFinding(
                r.Id, r.Scanner, r.RuleId, r.Severity, r.Title,
                r.FilePath, r.Line, r.Purl, r.FirstSeen,
                earliest.TryGetValue((r.ProjectId, r.Hash), out var age) ? age : r.FirstSeen,
                introduced.TryGetValue(r.ProjectId, out var priorHashes) && priorHashes is not null
                    ? !priorHashes.Contains(r.Hash)
                    : null))
            .ToArray();

        return new AgentFindingsPage(rows, total, total > rows.Length, null);
    }

    /// <summary>
    /// One finding, with the surrounding source when this product happens to
    /// hold it.
    ///
    /// The id is checked against the agent's scope rather than trusted. A
    /// finding id is a guid an agent could have been handed by anyone, and
    /// "looks like one of ours" is not authorization.
    /// </summary>
    public async Task<AgentFindingDetail?> FindingAsync(
        AgentIdentity agent, Guid findingId, int contextLines = 12, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);

        var row = await (
            from f in _db.Findings.AsNoTracking()
            join cv in _db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where f.Id == findingId && projects.Contains(cv.ProjectId)
            select new
            {
                f.Id, f.Scanner, f.RuleId, f.Severity, f.Title, f.Description,
                f.FilePath, f.Line, f.Snippet, f.Purl, f.FirstSeen, f.LastSeen,
                cv.ProjectId, cv.CommitSha, cv.VersionString,
            }).SingleOrDefaultAsync(ct);

        // Null for "not yours" as well as "no such thing". Distinguishing them
        // would confirm the existence of a finding outside the agent's scope,
        // which is the one bit this surface is supposed to withhold.
        if (row is null) return null;

        var context = row.FilePath is { Length: > 0 } && row.Line is not null
            ? await ContextAsync(row.ProjectId, row.Id, contextLines, ct)
            : null;

        // The snippet the scanner captured is kept even when full context
        // exists: it is what the tool actually flagged, which is not always
        // what the file says today.
        return new AgentFindingDetail(
            row.Id, row.Scanner, row.RuleId, row.Severity, row.Title, row.Description,
            row.FilePath, row.Line, row.Snippet, row.Purl,
            row.CommitSha, row.VersionString, row.FirstSeen, row.LastSeen, context);
    }

    /// <summary>
    /// The dependency graph for a project's newest SBOM, as flat edges plus
    /// the packages they connect.
    ///
    /// Flat rather than nested: the question an agent asks here is "what pulls
    /// this in", and answering it from a tree means walking the whole tree,
    /// whereas the edge list answers it directly. The caller can nest if it
    /// wants to.
    ///
    /// TFND-320: each package also says where it sits — dev or runtime (the
    /// producer's word), direct or transitive, and which DIRECT dependencies pull
    /// it in, because that is the thing to upgrade and rebuilding it from the
    /// edges was every agent's first job. Placed by <see cref="DependencyRoles"/>,
    /// the same walk the staleness worklist and the rollup use.
    ///
    /// Paged, because an SBOM can run to thousands of packages: a page of
    /// packages, and the edges INTO them — what pulls each one in — so the
    /// pages of a full walk together carry every edge exactly once.
    /// </summary>
    public async Task<AgentDependencyGraph?> DependenciesAsync(
        AgentIdentity agent, Guid projectId, int? limit = null, int? offset = null, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var snapshot = await (
            from s in _db.SbomSnapshots.AsNoTracking()
            join cv in _db.ComponentVersions.AsNoTracking() on s.ComponentVersionId equals cv.Id
            where cv.ProjectId == projectId
            orderby cv.CreatedAt descending
            select new { s.Id, s.ToolName, cv.CommitSha, cv.CreatedAt })
            .FirstOrDefaultAsync(ct);

        if (snapshot is null) return null;

        var packages = await _db.SbomComponents.AsNoTracking()
            .Where(c => c.SbomSnapshotId == snapshot.Id)
            .Select(c => new { c.Id, c.Purl, c.Name, c.Version, c.License, c.Kind, c.LatestVersion })
            .ToArrayAsync(ct);

        var edges = await _db.SbomDependencies.AsNoTracking()
            .Where(d => d.SbomSnapshotId == snapshot.Id)
            .Select(d => new { d.ParentComponentId, d.ChildComponentId })
            .ToArrayAsync(ct);

        var placed = await DependencyRoles.LoadAsync(_db, [snapshot.Id], ct);

        // Vulnerabilities attached to the packages, so an agent asking for the
        // graph does not then have to ask about each node in turn. This is the
        // question it was going to ask next.
        var vulnerable = await _db.Vulnerabilities.AsNoTracking()
            .Where(v => v.SbomComponent!.SbomSnapshotId == snapshot.Id)
            .Select(v => new { v.SbomComponentId, v.AdvisoryId, v.Severity })
            .ToArrayAsync(ct);

        var byId = packages.ToDictionary(p => p.Id, p => p.Purl);
        var advisories = vulnerable
            .GroupBy(v => v.SbomComponentId)
            .ToDictionary(
                g => g.Key,
                g => g.OrderByDescending(v => v.Severity).Select(v => v.AdvisoryId).ToArray());

        var ordered = packages.OrderBy(p => p.Purl, StringComparer.Ordinal).ToArray();
        var take = Math.Clamp(limit ?? DependencyPageDefault, 1, DependencyPageMax);
        var skip = Math.Max(0, offset ?? 0);
        var page = ordered.Skip(skip).Take(take).ToArray();
        var onPage = page.Select(p => p.Id).ToHashSet();

        var nodes = page
            .Select(p =>
            {
                var role = placed.For(p.Id);
                return new AgentPackage(
                    p.Purl, p.Name, p.Version, p.License, p.Kind, p.LatestVersion,
                    advisories.TryGetValue(p.Id, out var ids) ? ids : [])
                {
                    DevDependency = role?.DevDependency ?? false,
                    Direct = role?.Direct,
                    PulledInBy = Refs(role),
                    PulledInByTotal = role?.PulledInBy.Count ?? 0,
                    CurrentReleasedAt = role?.CurrentReleasedAt,
                    LatestReleasedAt = role?.LatestReleasedAt,
                };
            })
            .ToArray();

        // Edges whose endpoints are missing are dropped rather than emitted
        // with nulls. A dangling edge is an ingest defect, and passing it
        // through would make it an agent's problem to interpret.
        var valid = edges
            .Where(e => byId.ContainsKey(e.ParentComponentId) && byId.ContainsKey(e.ChildComponentId))
            .ToArray();
        var links = valid
            .Where(e => onPage.Contains(e.ChildComponentId))
            .Select(e => new AgentDependencyEdge(byId[e.ParentComponentId], byId[e.ChildComponentId]))
            .ToArray();

        return new AgentDependencyGraph(
            projectId, snapshot.CommitSha, snapshot.ToolName, snapshot.CreatedAt, nodes, links)
        {
            DirectSource = placed.Source ?? DependencyRoles.SourceNone,
            TotalPackages = ordered.Length,
            TotalEdges = valid.Length,
            Offset = skip,
        };
    }

    private const int DependencyPageDefault = 500;
    private const int DependencyPageMax = 2000;

    // A package's direct dependencies, capped: a deep transitive can sit under dozens, and the
    // first few by name say what to bump. The total travels beside the list.
    private const int PulledInByCap = 10;

    private static IReadOnlyList<AgentDependencyRef> Refs(DependencyRole? role) =>
        role is null
            ? []
            : role.PulledInBy.Take(PulledInByCap).Select(r => new AgentDependencyRef(r.Name, r.Version, r.Purl)).ToArray();

    /// <summary>
    /// What has been suppressed, and why (F11.3).
    ///
    /// Both mechanisms, because they answer the same question and an agent that
    /// saw only one would propose work that has already been declined:
    /// suppressions (a person muted this finding) and VEX statements (this CVE
    /// does not reach us, and here is the argument).
    ///
    /// Expired suppressions are included and MARKED. A suppression that lapsed
    /// is exactly the case where "why is this still open" has a real answer.
    ///
    /// One remaining case, now a shrinking one: suppressions written before
    /// TFND-132 carry no client at all. <c>SuppressionMatcher</c> keeps their
    /// original instance-wide behaviour — retroactively narrowing them would
    /// silently un-suppress findings people have already signed off — so they
    /// genuinely silence this project and cannot be filtered out without
    /// telling an agent a finding is open when ingest suppresses it.
    ///
    /// They are returned marked <c>InstanceWide</c>, with the reason and the
    /// author withheld, because there is no record of which client wrote them.
    /// "This rule is muted here" is a fact about the caller's own project;
    /// whose decision it was is not the caller's to read. Every row written
    /// since TFND-132 carries a tenant, so this set only shrinks.
    /// </summary>
    public async Task<AgentSuppressionState?> SuppressionsAsync(
        AgentIdentity agent, Guid projectId, DateTimeOffset asOf, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        // Anchored in this scope: the caller's own, reason and author included.
        var anchored = await (
            from s in _db.Suppressions.AsNoTracking()
            join f in _db.Findings.AsNoTracking() on s.FindingId equals f.Id
            join cv in _db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where s.FindingId != null && projects.Contains(cv.ProjectId)
            select s).ToArrayAsync(ct);

        // Rule-scoped rows that belong to this project, or to its client.
        var clientId = await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId)
            .Select(p => (Guid?)p.ClientId)
            .SingleOrDefaultAsync(ct);

        var ruleScoped = await _db.Suppressions.AsNoTracking()
            .Where(s => s.FindingId == null && s.ClientId != null
                        && s.ClientId == clientId
                        && (s.ProjectId == null || s.ProjectId == projectId))
            .ToArrayAsync(ct);

        // Legacy: written before suppressions carried a tenant. Still applies
        // here, and there is no record of who asked for it.
        var legacy = await _db.Suppressions.AsNoTracking()
            .Where(s => s.FindingId == null && s.ClientId == null)
            .ToArrayAsync(ct);

        var mine = anchored.Concat(ruleScoped).ToArray();

        var authorIds = mine.Select(s => s.CreatedByUserId).Distinct().ToArray();
        var authors = await _db.Users.AsNoTracking()
            .Where(u => authorIds.Contains(u.Id))
            .Select(u => new { u.Id, u.DisplayName })
            .ToArrayAsync(ct);
        var names = authors.ToDictionary(a => a.Id, a => a.DisplayName);

        var suppressions = mine
            .Select(s => new AgentSuppression(
                s.Id, s.Scope, s.RuleId, s.FilePath, s.FindingId, s.Reason,
                names.TryGetValue(s.CreatedByUserId, out var name) ? name : "(unknown)",
                s.CreatedByRole, s.CreatedAt, s.ExpiresAt,
                s.ExpiresAt is not null && s.ExpiresAt <= asOf,
                InstanceWide: false))
            .Concat(legacy.Select(s => new AgentSuppression(
                s.Id, s.Scope, s.RuleId, s.FilePath, s.FindingId,
                // The rule and the expiry are the operative facts and they are
                // about this project. Whose decision it was, nothing records.
                "(written before suppressions carried a tenant — author unknown)",
                "(withheld)",
                s.CreatedByRole, s.CreatedAt, s.ExpiresAt,
                s.ExpiresAt is not null && s.ExpiresAt <= asOf,
                InstanceWide: true)))
            .OrderBy(s => s.Expired)
            .ThenBy(s => s.InstanceWide)
            .ThenByDescending(s => s.CreatedAt)
            .ToArray();

        var vex = await _db.VexStatements.AsNoTracking()
            .Where(v => v.ProjectId == projectId && v.RetiredAt == null)
            .Select(v => new AgentVexStatement(
                v.AdvisoryId, v.Purl, v.Status, v.Justification, v.ImpactStatement, v.CreatedAt))
            .ToArrayAsync(ct);

        return new AgentSuppressionState(
            projectId,
            suppressions,
            vex.OrderBy(v => v.AdvisoryId, StringComparer.Ordinal).ToArray());
    }

    /// <summary>
    /// The suppression sets that apply to a project (TFND-314, ADR 0021): each set attached to it or
    /// to its client, with the justification, the owner, the review date and every rule + path entry
    /// — what an agent needs to know before proposing to fix (or to re-raise) a finding a set
    /// dismissed. Lapsed sets are included and marked: a set past its review date has stopped
    /// applying, which is exactly the case where "why did this reopen" has an answer.
    ///
    /// Read-only, like every tool here. Authoring, editing and attaching sets are person decisions
    /// (ADR 0019) and have no MCP surface.
    /// </summary>
    public async Task<IReadOnlyList<AgentSuppressionSet>?> SuppressionSetsAsync(
        AgentIdentity agent, Guid projectId, DateTimeOffset asOf, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var clientId = await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId).Select(p => p.ClientId).SingleAsync(ct);

        // Only the attachments that reach THIS project: which other tenants carry a set is not the
        // caller's to read.
        var attachments = await _db.SuppressionSetAttachments.AsNoTracking()
            .Where(a => a.DetachedAt == null && a.ClientId == clientId && (a.ProjectId == null || a.ProjectId == projectId))
            .ToArrayAsync(ct);
        if (attachments.Length == 0) return [];

        var setIds = attachments.Select(a => a.SetId).Distinct().ToArray();
        var sets = await _db.SuppressionSets.AsNoTracking().Include(s => s.Entries)
            .Where(s => setIds.Contains(s.Id)).ToArrayAsync(ct);
        var ownerIds = sets.Select(s => s.OwnerUserId).Distinct().ToArray();
        var owners = await _db.Users.AsNoTracking().Where(u => ownerIds.Contains(u.Id))
            .ToDictionaryAsync(u => u.Id, u => u.DisplayName, ct);

        return sets
            .OrderBy(s => s.Name, StringComparer.Ordinal)
            .Select(s => new AgentSuppressionSet(
                s.Id, s.Name, s.Justification, owners.GetValueOrDefault(s.OwnerUserId, "(unknown)"),
                s.ReviewBy, Lapsed: !s.IsLive(asOf),
                s.Entries.OrderBy(e => e.PathGlob, StringComparer.Ordinal)
                    .Select(e => new AgentSuppressionSetEntry(e.RuleIds, e.PathGlob, e.Scanner)).ToArray(),
                attachments.Where(a => a.SetId == s.Id)
                    .Select(a => new AgentSuppressionSetAttachment(
                        a.ProjectId is null ? "client" : "project", a.Reason, a.AttachedAt)).ToArray()))
            .ToArray();
    }

    /// <summary>
    /// The release decision for a project's latest canonical build (TFND-236).
    ///
    /// The question an agent sent to remediate something actually has. "What
    /// findings exist" is the question it can already ask, and answering only
    /// that leaves it guessing at which of them stand between this build and a
    /// release — a guess it will make confidently and wrongly, because severity
    /// is not the same thing as a gate.
    ///
    /// Delegates to <see cref="GateDecisionService"/>, the same evaluation the
    /// dashboard and the CLI gate read. Not a second implementation: a gate
    /// verdict that disagreed with the CLI's would be worse than no verdict at
    /// all, because an agent would report it to someone who then ran the CLI.
    /// </summary>
    public async Task<AgentGateDecision?> GateAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var (status, result) = await _gates.ForLatestAsync(projectId, ct);

        // The non-Ok statuses are reported rather than collapsed into a null.
        // "This project has never been built" and "this project is not yours"
        // are different answers, and only one of them means the agent should
        // stop asking.
        if (status != GateDecisionStatus.Ok || result is null)
        {
            return new AgentGateDecision(
                projectId, null, null, null, null,
                Unavailable: status switch
                {
                    GateDecisionStatus.NoBuilds =>
                        "This project has no canonical build yet, so there is nothing to gate. A "
                        + "build on a pull-request branch does not count — gates judge main.",
                    GateDecisionStatus.NoPolicy =>
                        "This instance has no default risk policy seeded, so no verdict can be "
                        + "computed. That is an operator problem, not a remediation one.",
                    GateDecisionStatus.ProjectNotFound =>
                        "That project no longer exists.",
                    _ => "No verdict is available for this project.",
                },
                [], null, null, null, null);
        }

        var gates = result.Evaluation.Results
            .Where(g => g.Enabled)
            .Select(g => new AgentGateRow(
                g.Key, g.Verdict.ToString(), g.Blocks, g.Observed, g.Threshold, g.Reason))
            // Blocking first: the agent is here to clear a gate, and the rows
            // that block are the work. Within that, by verdict then key, so the
            // order is stable across calls rather than whatever the evaluator
            // happened to emit.
            .OrderByDescending(g => g.Blocks)
            .ThenBy(g => g.Verdict, StringComparer.Ordinal)
            .ThenBy(g => g.Key, StringComparer.Ordinal)
            .ToArray();

        return new AgentGateDecision(
            projectId,
            result.Current.CommitSha,
            result.Current.VersionString,
            result.Current.LatestCreatedAt,
            result.Mode.ToString(),
            Unavailable: null,
            gates,
            result.Evaluation.ClearToShip,
            result.Evaluation.Blocking,
            result.CurrentScore,
            result.CurrentBand);
    }

    /// <summary>
    /// The score for the latest canonical build, and where it came from
    /// (TFND-236).
    ///
    /// The breakdown is the point. A bare number invites an agent to invent a
    /// weighting of its own — "criticals are probably most of it" — and then to
    /// prioritise against a model this instance does not use. The per-category
    /// contribution says which work moves the number, which is the only thing
    /// the number is good for.
    ///
    /// Saturated categories are flagged, because they invert the usual advice:
    /// a category at its ceiling cannot get worse, so fixing one more finding
    /// in it moves nothing until the count drops below the clamp.
    /// </summary>
    public async Task<AgentScore?> ScoreAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var (status, result) = await _gates.ForLatestAsync(projectId, ct);
        if (status != GateDecisionStatus.Ok || result is null)
        {
            return new AgentScore(
                projectId, null, null, null, null, null, null, null, [],
                Unavailable: status == GateDecisionStatus.NoBuilds
                    ? "This project has no canonical build yet, so it is unscored. Unscored is not "
                      + "a score of zero and not a clean bill of health."
                    : "No score is available for this project.");
        }

        var risk = result.CurrentRisk;

        // Every category, including the disabled ones, each saying which it is.
        // An agent told only about the enabled ones cannot tell "this project
        // does not score DAST" from "this project scores DAST at zero", and
        // those lead to opposite advice.
        var categories = risk.Breakdown
            .Select(Figures)
            .OrderByDescending(c => c.Contribution)
            .ThenBy(c => c.Key, StringComparer.Ordinal)
            .ToArray();

        return new AgentScore(
            projectId,
            result.Current.CommitSha,
            result.Current.VersionString,
            result.CurrentScore,
            result.CurrentBand,
            result.PriorScore,
            result.PriorScore is { } prior ? Math.Round(result.CurrentScore - prior, 1) : null,
            result.PolicyName,
            categories,
            Unavailable: null);
    }

    /// <summary>
    /// What is behind one score category, for the build the score came from (TFND-317).
    ///
    /// get_score says WHERE the points are; this says WHAT they are, so an agent sent to bring a
    /// score down can pick the category costing the most and leave with a worklist instead of a
    /// number. The goal it exists for, in Scott's words: the agent "needs to see scoring so it
    /// knows what to remediate".
    ///
    /// Two rules make it trustworthy, and both are about not becoming a second source of truth:
    ///
    /// - THE SAME BUILD. The score comes from <see cref="GateDecisionService"/>, and the list is
    ///   read from the exact build ids that scoring pass used (<see cref="CategoryFindingsQuery.ForBuild"/>),
    ///   not re-resolved from a sha. A list and a number about two different builds would look
    ///   like one answer and be two.
    /// - THE SAME QUERIES. Every list is the one the category detail page already shows
    ///   (<see cref="CategoryFindingsQuery"/>, the hub's image query, the scorer's own scanner
    ///   expectations). Nothing here re-derives which rows count. The scorer's own count for the
    ///   category travels beside the list, so a disagreement is visible in the answer rather
    ///   than discovered by somebody comparing screens.
    ///
    /// Null for a project outside the token's scope — the same answer every other read gives, so
    /// this tool confirms nothing about a project its caller cannot see.
    /// </summary>
    public async Task<AgentCategoryDetail?> ScoreCategoryAsync(
        AgentIdentity agent, Guid projectId, AgentCategoryRequest request, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        // Matched case-insensitively and answered in canonical form; an unknown key is refused
        // with the list, because "try again" is useless without the keys to try.
        var key = RiskCategoryNames.All.FirstOrDefault(k =>
            string.Equals(k, request.Category?.Trim(), StringComparison.OrdinalIgnoreCase));
        if (key is null)
        {
            return AgentCategoryDetail.Refused(projectId,
                $"'{request.Category}' is not a score category. Valid keys: {string.Join(", ", RiskCategoryNames.All)}.");
        }

        var sha = string.IsNullOrWhiteSpace(request.CommitSha) ? null : request.CommitSha.Trim();
        var (status, result) = await _gates.ForCommitAsync(projectId, sha, ct);
        if (status != GateDecisionStatus.Ok || result?.CurrentInputs is not { } inputs || result.PolicyConfig is not { } policy)
        {
            return AgentCategoryDetail.Unscored(projectId, key, status switch
            {
                GateDecisionStatus.NoBuilds when sha is not null =>
                    $"No canonical build of this project has commit '{sha}'. This tool reads the builds "
                    + "get_score and list_builds score — main or master, no pull-request ref. Omit "
                    + "commitSha for the latest.",
                GateDecisionStatus.NoBuilds =>
                    "This project has no canonical build yet, so it is unscored and no category has "
                    + "anything behind it. Unscored is not a score of zero and not a clean bill of health.",
                _ => "No score is available for this project.",
            });
        }

        var row = result.CurrentRisk.Breakdown.FirstOrDefault(b => b.Key == key);
        var detail = new AgentCategoryDetail(
            projectId, result.Current.CommitSha, result.Current.VersionString, result.PolicyName, key,
            row is null ? null : Figures(row),
            ScorerInputs: null, ScorerCounted: null, ItemKind: null, Items: [], Total: 0, Matching: 0, Offset: 0,
            Summary: null, Closure: null, Note: null, Unavailable: null, Refusal: null);

        // Not scored is its own answer, and the opposite of scoring zero: there is nothing to fix
        // here for the score's sake, and a list would invite work that moves nothing.
        if (row is null)
        {
            return detail with
            {
                Note = $"'{key}' is not scored for this project: policy '{result.PolicyName}' has no such "
                     + "category once it is fitted to the project's archetype (a library, for example, "
                     + "is not scored on DAST or base images). That is not a score of zero — fixing "
                     + "anything here will not move the number.",
            };
        }

        if (!row.Enabled)
        {
            return detail with
            {
                Note = $"'{key}' is disabled in policy '{result.PolicyName}', so it is NOT scored. That is "
                     + "different from scoring zero — fixing anything here will not move the number.",
            };
        }

        var query = _categories.ForBuild(result.CurrentBuildIds);
        var list = key switch
        {
            RiskCategoryNames.Cve => await CveListAsync(query, projectId, inputs, ct),
            RiskCategoryNames.SbomStaleness => await StalenessListAsync(query, projectId, inputs, policy, ct),
            RiskCategoryNames.Coverage => await CoverageListAsync(query, projectId, inputs, policy, ct),
            RiskCategoryNames.Tests => await TestsListAsync(query, projectId, inputs, ct),
            RiskCategoryNames.License => await LicenseListAsync(query, projectId, inputs, ct),
            RiskCategoryNames.MissingScanners => await MissingScannersListAsync(query, projectId, inputs, policy, ct),
            RiskCategoryNames.BaseImageAge => await BaseImageListAsync(query, projectId, inputs, policy, ct),
            RiskCategoryNames.Quality => await QualityListAsync(query, projectId, inputs, ct),
            _ => await FindingListAsync(query, projectId, key, inputs, ct),
        };

        // Paging over the scorer-ordered list: worst first, so the first page is the work.
        IEnumerable<IAgentCategoryItem> matching = list.Items;
        if (request.Contains is { Length: > 0 } fragment)
            matching = matching.Where(i => i.MatchText().Contains(fragment.Trim(), StringComparison.OrdinalIgnoreCase));
        var matched = matching.ToArray();

        var take = Math.Clamp(request.Limit ?? 100, 1, 500);
        var skip = Math.Max(0, request.Offset ?? 0);
        var page = matched.Skip(skip).Take(take).ToArray();

        // The closure is only meaningful for a stale component, and it reads the whole SBOM graph,
        // so it is computed for the one component asked about rather than for every row.
        IReadOnlyList<AgentClosureComponent>? closure = null;
        string? closureNote = null;
        if (request.Purl is { Length: > 0 } purl)
        {
            if (key == RiskCategoryNames.SbomStaleness)
            {
                closure = (await query.StalenessClosureAsync(projectId, null, purl.Trim(), ct))
                    .Select(c => new AgentClosureComponent(c.Name, c.Version, c.Purl, c.Clicked, c.Outdated, c.AlreadyExempt, c.Via))
                    .ToArray();
                if (closure.Count == 0)
                    closureNote = $"'{purl}' is not a component of this build's SBOM, so it has no closure.";
            }
            else
            {
                closureNote = "'purl' only applies to sbomStaleness; it was ignored.";
            }
        }

        var notes = new[] { list.Note, CountNote(list, key), closureNote }.Where(n => n is not null);
        return detail with
        {
            ScorerInputs = list.ScorerInputs,
            ScorerCounted = list.ScorerCounted,
            ItemKind = list.ItemKind,
            Items = page,
            Total = list.Items.Count,
            Matching = matched.Length,
            Offset = skip,
            Summary = list.Summary,
            Closure = closure,
            Note = notes.Any() ? string.Join(" ", notes) : null,
        };
    }

    // One category's figures, rounded the same way for get_score and get_score_category so an
    // agent holding both reads the same numbers.
    private static AgentScoreCategory Figures(RiskCategoryBreakdown c) => new(
        c.Key, c.Enabled, Math.Round(c.EffectiveMax, 1), Math.Round(c.SubScore, 3),
        Math.Round(c.Contribution, 1), c.Saturated);

    // Said when the list and the scorer's count differ, which is the one way this tool could
    // otherwise mislead. The scorer's count is the one the points come from.
    private static string? CountNote(CategoryList list, string key)
    {
        if (list.ScorerCounted is not { } counted || counted == list.Items.Count) return null;

        var why = key switch
        {
            RiskCategoryNames.Tests =>
                "The scorer counts failures from the test report's totals; the list is the failed cases "
                + "that were ingested individually, capped at 500.",
            RiskCategoryNames.License =>
                "The scorer counts a package once per build of this commit that ships it; the list names "
                + "each package once.",
            _ =>
                "Rows whose severity this category does not weight (Info, or a Medium secret), or a "
                + "scanner severity ceiling in the policy that moves a finding to another band, are listed "
                + "here but not counted there.",
        };
        return $"The list has {list.Items.Count} item(s) and the scorer counted {counted}. {why} The "
             + "scorer's count is the one the points come from.";
    }

    private static async Task<CategoryList> FindingListAsync(
        CategoryFindingsQuery query, Guid projectId, string key, RiskInputs i, CancellationToken ct)
    {
        var rows = await query.LoadAsync(projectId, null, key, ct);
        return FindingList(rows, key, i, summary: null);
    }

    private static CategoryList FindingList(
        IReadOnlyList<CategoryFinding> rows, string key, RiskInputs i, object? summary)
    {
        // Open only: that is what the scorer counts. Dismissed and fixed rows are counted in the
        // summary instead of listed, so "why is the page longer than this" has an answer.
        var open = rows
            .Where(r => r.Status == FindingStatus.Open)
            .Select(r => (IAgentCategoryItem)new AgentCategoryFinding(
                r.Id, r.Scanner.ToString(), r.RuleId, r.Severity.ToString(), r.Title,
                r.FilePath, r.Line, r.SubCategory))
            .ToArray();
        var notCounted = rows
            .Where(r => r.Status != FindingStatus.Open)
            .GroupBy(r => r.Status.ToString())
            .ToDictionary(g => g.Key, g => g.Count());

        Dictionary<string, object?> inputs = key switch
        {
            RiskCategoryNames.Secrets => new() { ["verified"] = i.SecretsVerified, ["unverified"] = i.SecretsUnverified },
            RiskCategoryNames.SastSevere => new() { ["critical"] = i.SastCritical, ["high"] = i.SastHigh },
            RiskCategoryNames.SastLow => new() { ["medium"] = i.SastMedium, ["low"] = i.SastLow },
            RiskCategoryNames.IacSevere => new() { ["critical"] = i.IacCritical, ["high"] = i.IacHigh },
            RiskCategoryNames.DastSevere => new() { ["critical"] = i.DastCritical, ["high"] = i.DastHigh },
            RiskCategoryNames.DastLow => new() { ["medium"] = i.DastMedium, ["low"] = i.DastLow },
            RiskCategoryNames.Quality => new() { ["high"] = i.QualityHigh, ["medium"] = i.QualityMedium, ["low"] = i.QualityLow },
            RiskCategoryNames.Accessibility => new() { ["severe"] = i.A11ySevere, ["moderate"] = i.A11yModerate, ["minor"] = i.A11yMinor },
            _ => new(),
        };
        var counted = inputs.Values.Sum(v => v is int n ? n : 0);

        return new CategoryList("finding", open, inputs, counted,
            Summary: summary ?? new { notCounted },
            Note: open.Length > 0
                ? "Each item is a finding id; call get_finding for its code context. Fixing one moves the "
                  + "score only once the next build is ingested."
                : null);
    }

    private static async Task<CategoryList> QualityListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, CancellationToken ct)
    {
        var overview = await query.QualityOverviewAsync(projectId, null, ct);
        var notCounted = overview.Findings
            .Where(r => r.Status != FindingStatus.Open)
            .GroupBy(r => r.Status.ToString())
            .ToDictionary(g => g.Key, g => g.Count());

        // The quality-gate verdict rides along: it is the other half of "is quality a problem",
        // though only the findings move this category's points.
        return FindingList(overview.Findings, RiskCategoryNames.Quality, i, new
        {
            notCounted,
            ran = overview.Ran,
            qualityGate = overview.Gate is { } g
                ? new { g.Status, g.Source, failedConditions = g.Conditions.Where(c => c.Failed).Select(c => c.Metric).ToArray() }
                : null,
        });
    }

    private static async Task<CategoryList> CveListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, CancellationToken ct)
    {
        var rows = await query.CvesAsync(projectId, null, ct);

        // A VEX-suppressed row is the project's settled argument that the CVE does not reach it;
        // the scorer leaves it out, so the list does too, and says how many.
        var counted = rows
            .Where(r => !r.VexSuppressed)
            .Select(r => (IAgentCategoryItem)new AgentCategoryCve(
                r.AdvisoryId, r.Severity.ToString(), r.Package, r.Version, r.Purl, r.Cvss, r.FixedIn, r.ReferenceUrl))
            .ToArray();

        return new CategoryList("cve", counted,
            new Dictionary<string, object?>
            {
                ["critical"] = i.CveCritical, ["high"] = i.CveHigh, ["medium"] = i.CveMedium, ["low"] = i.CveLow,
            },
            i.CveCritical + i.CveHigh + i.CveMedium + i.CveLow,
            Summary: new { vexSuppressed = rows.Count(r => r.VexSuppressed), kevListed = i.KevListedCves, ranSca = i.RanSca },
            Note: !i.RanSca
                ? "No dependency-vulnerability (SCA) scan ran on this build, so zero CVEs here is unassessed, "
                  + "not clean."
                : counted.Length > 0
                    ? "'fixedIn' is the version that clears the advisory, when the scanner knows one."
                    : null);
    }

    private static async Task<CategoryList> StalenessListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, RiskPolicyConfig policy, CancellationToken ct)
    {
        var (rows, placed) = await StalenessRowsAsync(query, projectId, ct);
        var sbom = await query.SbomSummaryAsync(projectId, null, ct);

        // TFND-321: the scorer's own terms — runtime and dev counts and the dev factor it applied —
        // from the one derivation the scorer itself uses, so the figures here multiply out to the
        // sub-score rather than restating a count that no longer does.
        var t = RiskScorer.SbomStaleness(
            policy.Categories.TryGetValue(RiskCategoryNames.SbomStaleness, out var cat) ? cat.Weights : new(), i);

        var now = DateTimeOffset.UtcNow;
        var counted = rows
            .Where(r => r.Row.ExemptVexId is null)
            .Select(r => (IAgentCategoryItem)new AgentStaleComponent(
                r.Row.Name, r.Row.Version, r.Row.LatestVersion, r.Row.DaysBehind, r.Row.Stale, r.Row.Purl)
            {
                // The row's own flag, the one the scorer split on (TFND-321). The graph role carries
                // the same column, but a row the graph cannot place must not read as runtime here
                // while the scorer counted it as dev.
                DevDependency = r.Row.Dev,
                Direct = r.Role?.Direct,
                PulledInBy = Refs(r.Role),
                PulledInByTotal = r.Role?.PulledInBy.Count ?? 0,
                CurrentReleasedAt = r.Role?.CurrentReleasedAt,
                CurrentReleaseAgeDays = r.Role?.CurrentReleasedAt is { } at ? (int)(now - at).TotalDays : null,
                LatestReleasedAt = r.Role?.LatestReleasedAt,
            })
            .ToArray();

        string? note = sbom is null
            ? "No SBOM was ingested for this build, so freshness is unassessed — not fresh."
            : sbom.Checked == 0
                ? $"No registry version data is recorded for any of the {sbom.Components} components, so "
                  + "freshness is unproven — not fresh. The enrich-versions step did not run or found nothing."
                : counted.Length > 0
                    ? "'outdated' means any newer version exists, a new major included; 'stale' means that "
                      + "newer release itself shipped over 180 days ago. Vulnerable components are scored "
                      + $"under cve, not here. A devDependency counts {Factor(t.DevFactor)} of a runtime one "
                      + "(scorerInputs.devFactor) over the same denominator, every component: "
                      + "scorerInputs.weightedOutdated / components × outdatedWeight + weightedStale / "
                      + "components × staleWeight is the sub-score before the 0..1 clamp. 'pulledInBy' "
                      + "names the direct dependencies that bring a transitive "
                      + "package in — those are what to upgrade. Pass a purl to see which other outdated "
                      + "components hang off the same top-level dependencies."
                    : null;

        return new CategoryList("outdatedPackage", counted,
            new Dictionary<string, object?>
            {
                ["components"] = t.Components, ["outdated"] = t.Outdated, ["stale"] = t.Stale,
                // TFND-321: the split and the weighting, so the sub-score multiplies out by hand.
                ["outdatedRuntime"] = t.OutdatedRuntime, ["outdatedDev"] = t.OutdatedDev,
                ["staleRuntime"] = t.StaleRuntime, ["staleDev"] = t.StaleDev,
                ["devFactor"] = t.DevFactor,
                // True: the policy does not set devFactor and the default applied.
                ["devFactorDefaulted"] = t.DevFactorDefaulted,
                ["weightedOutdated"] = t.WeightedOutdated, ["weightedStale"] = t.WeightedStale,
                ["outdatedWeight"] = t.OutdatedWeight, ["staleWeight"] = t.StaleWeight,
                ["rawSubScore"] = Math.Round(t.RawSubScore, 6),
            },
            // Every listed package is counted — a dev one at devFactor of the weight, not left out —
            // so the count still equals the list. The weighting is in scorerInputs, not here.
            t.Outdated,
            Summary: new
            {
                exempt = rows.Count(r => r.Row.ExemptVexId is not null),
                staleCount = counted.Count(c => ((AgentStaleComponent)c).Stale),
                devCount = counted.Count(c => ((AgentStaleComponent)c).DevDependency),
                directSource = placed.Source,
                sbom = sbom is null ? null : new { sbom.ToolName, sbom.Components, sbom.Checked, sbom.Outdated, sbom.Vulnerable },
            },
            Note: note);
    }

    /// <summary>
    /// The staleness rows of one scored build, each with its place in the graph (TFND-320). The ONE
    /// source for both get_score_category's sbomStaleness list and get_outdated_rollup, so the two
    /// cannot disagree about which packages a project has outdated: the rows are the category page's
    /// own (<see cref="CategoryFindingsQuery.SbomStalenessAllAsync"/>, which mirrors the scorer), the
    /// roles are <see cref="DependencyRoles"/>' single walk of the same build's SBOM.
    /// Exempt rows are returned, marked; the callers drop them, as the scorer does.
    /// </summary>
    private static async Task<(IReadOnlyList<(StaleComponent Row, DependencyRole? Role)> Rows, DependencyRoles Placed)>
        StalenessRowsAsync(CategoryFindingsQuery query, Guid projectId, CancellationToken ct)
    {
        var rows = await query.SbomStalenessAllAsync(projectId, null, ct);
        var placed = rows.Count == 0 ? DependencyRoles.Empty : await query.DependencyRolesAsync(projectId, null, ct);
        return (rows.Select(r => (r, placed.For(r.ComponentId))).ToArray(), placed);
    }

    // ---- The cross-project outdated rollup (TFND-320) ------------------------------------------

    // The rollup re-scores every project it reads (that is how it stays on the scorer's build), so
    // it reads at most this many — reported, never silently cut. A client id narrows the scope.
    private const int RollupProjectCap = 100;
    private const int RollupPackagesDefault = 100;
    private const int RollupPackagesMax = 500;
    private const int RollupDirectsDefault = 50;
    private const int RollupDirectsMax = 200;
    private const int RollupDirectPackagesCap = 25;

    /// <summary>
    /// Every outdated package across the token's scope, grouped, with the direct dependencies that
    /// bring them in (TFND-320).
    ///
    /// Built for the case that prompted it: one client with twenty near-identical repos, where the
    /// same fifteen test packages were outdated everywhere and came from five direct dependencies.
    /// Assembling that took an agent sixty calls and a client-side join, and the join is where a
    /// list like this goes wrong.
    ///
    /// It must not disagree with get_score_category, so it does not compute staleness at all: per
    /// project it takes the build <see cref="GateDecisionService"/> scored and reads that build's
    /// rows through <see cref="StalenessRowsAsync"/> — the very method the per-project list uses.
    /// A project whose staleness is unscored (no canonical build, category disabled or not in its
    /// policy) contributes nothing, as its get_score_category list is empty, and is named as such.
    ///
    /// "Upgrading X clears these" is stated carefully. Every item an upgrade of a direct dependency
    /// could touch is listed against it; the ones no other direct dependency pulls in are counted
    /// apart ('solelyVia'). Whether a bump really clears a transitive package depends on what the
    /// newer version depends on, which nothing here knows — the summary is where to look, not a
    /// promise.
    /// </summary>
    public async Task<AgentOutdatedRollup> OutdatedRollupAsync(
        AgentIdentity agent, AgentRollupRequest request, CancellationToken ct = default)
    {
        if (Denied(agent) is { } reason) return AgentOutdatedRollup.Refused(reason);

        var visible = Visible(agent);
        if (request.ClientId is { } clientId) visible = visible.Where(p => p.ClientId == clientId);
        var inScope = (await visible
                .Select(p => new { p.Id, p.Name, Client = p.Client!.Name })
                .ToArrayAsync(ct))
            .OrderBy(p => p.Client, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var projects = new List<AgentRollupProject>();
        var skipped = new List<AgentRollupSkipped>();
        var seen = new List<RollupOccurrence>();

        // One project at a time: each is a scoring pass on a shared DbContext, and the lab runs on
        // one core (TFND-303 was reverted for exactly this).
        foreach (var p in inScope.Take(RollupProjectCap))
        {
            var (status, result) = await _gates.ForCommitAsync(p.Id, null, ct);
            if (status != GateDecisionStatus.Ok || result?.CurrentInputs is null || result.PolicyConfig is null)
            {
                skipped.Add(new AgentRollupSkipped(p.Id, p.Name, p.Client,
                    "No canonical build, so unscored — its outdated packages are unassessed, not none."));
                continue;
            }

            var figures = result.CurrentRisk.Breakdown.FirstOrDefault(b => b.Key == RiskCategoryNames.SbomStaleness);
            if (figures is not { Enabled: true })
            {
                skipped.Add(new AgentRollupSkipped(p.Id, p.Name, p.Client,
                    $"sbomStaleness is not scored under policy '{result.PolicyName}', so nothing here moves its score."));
                continue;
            }

            var (rows, placed) = await StalenessRowsAsync(_categories.ForBuild(result.CurrentBuildIds), p.Id, ct);
            var counted = rows.Where(r => r.Row.ExemptVexId is null).ToArray();
            projects.Add(new AgentRollupProject(
                p.Id, p.Name, p.Client, result.Current.CommitSha, counted.Length, counted.Count(r => r.Row.Stale),
                Math.Round(figures.Contribution, 1), placed.Source)
            {
                // TFND-321: how many of them the scorer weighed at its devFactor rather than in full.
                OutdatedDev = counted.Count(r => r.Row.Dev),
            });

            foreach (var (row, role) in counted)
            {
                // What an upgrade could move for this row: the direct dependencies that pull it in,
                // and the package itself when the project depends on it directly.
                var levers = (role?.PulledInBy ?? [])
                    .Select(r => new RollupLever(Bare(r.Purl), PackageName(r.Name, r.Purl), r.Version,
                        placed.For(r.ComponentId)?.DevDependency ?? false))
                    .ToList();
                if (role?.Direct == true)
                    levers.Add(new RollupLever(Bare(row.Purl), PackageName(row.Name, row.Purl), row.Version, role.DevDependency));
                seen.Add(new RollupOccurrence(p.Id, p.Name, row, role, levers));
            }
        }

        // ---- Packages: one row per package, version and latest ---------------------------------
        var groups = seen
            .GroupBy(o => (Purl: Bare(o.Row.Purl), o.Row.Version, Latest: o.Row.LatestVersion ?? ""))
            .Select(g =>
            {
                var first = g.First();
                var perProject = g.GroupBy(o => (o.ProjectId, o.Project))
                    .Select(pp => new AgentOutdatedOccurrence(
                        pp.Key.ProjectId, pp.Key.Project,
                        pp.Any(o => o.Row.Stale),
                        pp.All(o => o.Role?.DevDependency ?? false),
                        DirectIn(pp.Select(o => o.Role?.Direct)),
                        pp.SelectMany(o => o.Role?.PulledInBy ?? []).Select(r => PackageName(r.Name, r.Purl))
                            .Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).Take(PulledInByCap).ToArray()))
                    .OrderBy(o => o.Project, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                var via = g.SelectMany(o => o.Role?.PulledInBy ?? []).Select(r => PackageName(r.Name, r.Purl))
                    .Distinct(StringComparer.Ordinal).Order(StringComparer.OrdinalIgnoreCase).ToArray();
                return new AgentOutdatedPackage(
                    PackageName(first.Row.Name, first.Row.Purl), CategoryFindingsQuery.EcosystemOf(first.Row.Purl), g.Key.Purl,
                    g.Key.Version, first.Row.LatestVersion,
                    g.Select(o => o.Role?.CurrentReleasedAt).FirstOrDefault(d => d is not null),
                    g.Select(o => o.Role?.LatestReleasedAt).FirstOrDefault(d => d is not null),
                    g.Select(o => o.Row.DaysBehind).FirstOrDefault(d => d is not null),
                    g.Any(o => o.Row.Stale),
                    Mix(perProject.Select(o => o.DevDependency), "dev", "runtime"),
                    perProject.All(o => o.Direct is null) ? "unknown" : Mix(perProject.Select(o => o.Direct == true), "direct", "transitive"),
                    via.Take(PulledInByCap).ToArray(), via.Length, perProject.Length, perProject);
            })
            .OrderByDescending(g => g.ProjectCount)
            .ThenByDescending(g => g.Stale)
            .ThenBy(g => g.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(g => g.Version, StringComparer.Ordinal)
            .ToArray();

        // ---- Direct dependencies: what an upgrade of each could clear --------------------------
        static string ItemKey(RollupOccurrence o) => $"{Bare(o.Row.Purl)}@{o.Row.Version}>{o.Row.LatestVersion}";
        var leverSets = seen.GroupBy(ItemKey)
            .ToDictionary(g => g.Key, g => g.Select(o => o.Levers.Select(l => l.Purl).ToHashSet(StringComparer.Ordinal)).ToArray());
        var unattributed = leverSets.Count(kv => kv.Value.Any(set => set.Count == 0));
        var directs = seen
            .SelectMany(o => o.Levers.Select(l => (Lever: l, Occurrence: o)))
            .GroupBy(x => x.Lever.Purl, StringComparer.Ordinal)
            .Select(g =>
            {
                var items = g.Select(x => ItemKey(x.Occurrence)).Distinct(StringComparer.Ordinal).ToArray();
                var solely = items.Count(i => leverSets[i].All(set => set.Count == 1 && set.Contains(g.Key)));
                var labels = g.Select(x => x.Occurrence)
                    .DistinctBy(ItemKey)
                    .OrderBy(o => o.Row.Name, StringComparer.OrdinalIgnoreCase)
                    .Select(o => $"{PackageName(o.Row.Name, o.Row.Purl)} {o.Row.Version} → {o.Row.LatestVersion}")
                    .ToArray();
                return new AgentDirectDependencySummary(
                    g.First().Lever.Name, CategoryFindingsQuery.EcosystemOf(g.Key), g.Key,
                    g.Select(x => x.Lever.Version).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray(),
                    Mix(g.DistinctBy(x => x.Occurrence.ProjectId).Select(x => x.Lever.Dev), "dev", "runtime"),
                    g.Any(x => Bare(x.Occurrence.Row.Purl) == g.Key && x.Occurrence.Role?.Direct == true),
                    g.Select(x => x.Occurrence.ProjectId).Distinct().Count(),
                    items.Length, solely, labels.Take(RollupDirectPackagesCap).ToArray());
            })
            .OrderByDescending(d => d.Items)
            .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var fragment = request.Contains?.Trim();
        var packagesMatching = string.IsNullOrEmpty(fragment) ? groups
            : groups.Where(g => g.MatchText().Contains(fragment, StringComparison.OrdinalIgnoreCase)).ToArray();
        var directsMatching = string.IsNullOrEmpty(fragment) ? directs
            : directs.Where(d => $"{d.Name} {d.Purl}".Contains(fragment, StringComparison.OrdinalIgnoreCase)).ToArray();

        var skip = Math.Max(0, request.Offset ?? 0);
        var take = Math.Clamp(request.Limit ?? RollupPackagesDefault, 1, RollupPackagesMax);
        var directSkip = Math.Max(0, request.DirectOffset ?? 0);
        var directTake = Math.Clamp(request.DirectLimit ?? RollupDirectsDefault, 1, RollupDirectsMax);

        return new AgentOutdatedRollup(
            request.ClientId, inScope.Length, Math.Min(inScope.Length, RollupProjectCap), projects, skipped,
            packagesMatching.Skip(skip).Take(take).ToArray(), groups.Length, packagesMatching.Length, skip,
            directsMatching.Skip(directSkip).Take(directTake).ToArray(), directs.Length, directsMatching.Length, directSkip,
            unattributed, Refusal: null);
    }

    private static string Bare(string purl) => VexResolver.StripPurlVersion(purl);

    // A dev factor as a reader would write it: 0.25, 1, 0.
    private static string Factor(double f) => f.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture);

    // One project's word on a package it may carry twice (two builds of one commit): direct if
    // any copy is, unknown only if none can say.
    private static bool? DirectIn(IEnumerable<bool?> copies)
    {
        var all = copies.ToArray();
        if (all.Any(d => d == true)) return true;
        return all.All(d => d is null) ? null : false;
    }

    // "dev" / "runtime" / "mixed" across the projects that have it.
    private static string Mix(IEnumerable<bool> flags, string yes, string no)
    {
        var all = flags.Distinct().ToArray();
        return all switch { [true] => yes, [false] => no, _ => "mixed" };
    }

    /// <summary>
    /// The name a person would type: the purl's namespace and name ("@types/node",
    /// "actions/checkout"), or the stored name when the purl has no namespace. CycloneDX keeps an
    /// npm scope in 'group', which the ingest contract does not carry, so the stored name of
    /// @types/node is just "node" — and a rollup that said "upgrade node" would send someone after
    /// the runtime.
    /// </summary>
    internal static string PackageName(string name, string purl)
    {
        if (!purl.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase)) return name;
        var path = Bare(purl)[4..];
        var cut = path.IndexOfAny(['?', '#']);
        if (cut >= 0) path = path[..cut];
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 3
            ? $"{Uri.UnescapeDataString(string.Join('/', parts[1..^1]))}/{Uri.UnescapeDataString(parts[^1])}"
            : name;
    }

    private sealed record RollupLever(string Purl, string Name, string Version, bool Dev);

    private sealed record RollupOccurrence(
        Guid ProjectId, string Project, StaleComponent Row, DependencyRole? Role, IReadOnlyList<RollupLever> Levers);

    private static async Task<CategoryList> CoverageListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, RiskPolicyConfig policy, CancellationToken ct)
    {
        var coverage = i.CoverageMeasured ? await query.CoverageAsync(projectId, null, ct) : null;
        var target = Weight(policy, RiskCategoryNames.Coverage, "targetPercent", 80);

        // The files with the most uncovered code first: the ones that move the percentage most.
        // A module ingested without per-file detail is listed as itself.
        var gaps = (coverage?.Modules ?? [])
            .SelectMany(m => m.Namespaces.Count == 0
                ? new[] { new AgentCoverageGap(m.Name, m.Name, Math.Round(m.SeqPercent, 1), m.CoveredSeq, m.TotalSeq, m.TotalSeq - m.CoveredSeq) }
                : m.Namespaces.SelectMany(n => n.Files).Select(f => new AgentCoverageGap(
                    f.Path, m.Name, Math.Round(f.SeqPercent, 1), f.CoveredSeq, f.TotalSeq, f.TotalSeq - f.CoveredSeq)).ToArray())
            .Where(g => g.Uncovered > 0)
            .OrderByDescending(g => g.Uncovered)
            .ThenBy(g => g.Path, StringComparer.Ordinal)
            .Select(g => (IAgentCategoryItem)g)
            .ToArray();

        return new CategoryList("file", gaps,
            new Dictionary<string, object?>
            {
                ["measured"] = i.CoverageMeasured, ["sequencePercent"] = Math.Round(i.SequenceCoveragePercent, 1),
                ["targetPercent"] = target,
            },
            ScorerCounted: null,
            Summary: coverage is null ? null : new
            {
                sequencePercent = Math.Round(coverage.SequencePercent, 1), coverage.CoveredSequences, coverage.TotalSequences,
                branchPercent = Math.Round(coverage.BranchPercent, 1), coverage.ToolName,
            },
            Note: !i.CoverageMeasured
                ? "No coverage report was ingested for this build. The points are for not measuring, and "
                  + "the remedy is publishing a coverage report — not writing tests against a number nobody took."
                : "The score is how far sequence coverage sits below the target; items are files by uncovered "
                  + "sequence points, most first.");
    }

    private static async Task<CategoryList> TestsListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, CancellationToken ct)
    {
        var failures = i.TestsMeasured ? await query.TestFailuresAsync(projectId, null, ct) : [];
        var items = failures
            .Select(f => (IAgentCategoryItem)new AgentTestFailure(f.Assembly, f.ClassName, f.Name, FirstLine(f.ErrorMessage)))
            .ToArray();

        return new CategoryList("testFailure", items,
            new Dictionary<string, object?> { ["measured"] = i.TestsMeasured, ["total"] = i.TestsTotal, ["failed"] = i.TestsFailed },
            i.TestsMeasured ? i.TestsFailed : null,
            Summary: null,
            Note: !i.TestsMeasured
                ? "No test report was ingested for this build. The points are for not measuring, and the "
                  + "remedy is publishing a test report."
                : null);
    }

    private static async Task<CategoryList> LicenseListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, CancellationToken ct)
    {
        var overview = await query.LicenseOverviewAsync(projectId, null, ct);
        var items = (overview?.Counted ?? [])
            .Select(r => (IAgentCategoryItem)new AgentLicensePackage(r.Purl, r.Name, r.Version, r.License, r.Tier.ToString()))
            .ToArray();

        return new CategoryList("package", items,
            new Dictionary<string, object?>
            {
                ["denied"] = i.LicenseDenied, ["strongCopyleft"] = i.LicenseStrongCopyleft, ["unknown"] = i.LicenseUnknown,
                ["obligations"] = i.LicenseComponents ?? i.SbomComponents,
            },
            i.LicenseDenied + i.LicenseStrongCopyleft + i.LicenseUnknown,
            Summary: overview is null ? null : new
            {
                overview.DeniedCount, overview.StrongCopyleftCount, overview.UnknownCount,
                obligations = overview.TotalComponents, overview.ResolvedApplied,
                policyDeny = overview.PolicyDeny, overview.DenyUnknown,
            },
            Note: overview is null
                ? "This build has no SBOM, so there are no package licences to score."
                : items.Length > 0
                    ? "A licence is a global fact a person attests, not something to resolve here. For an "
                      + "Unknown package, gather the evidence (repository, LICENSE file, package metadata) — "
                      + "get_license_worklist is the same list with the SBOM's declared text. A Denied or "
                      + "StrongCopyleft package is replaced, not argued with."
                    : null);
    }

    private static async Task<CategoryList> MissingScannersListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, RiskPolicyConfig policy, CancellationToken ct)
    {
        var weights = policy.Categories.TryGetValue(RiskCategoryNames.MissingScanners, out var cat)
            ? cat.Weights
            : new Dictionary<string, double>();

        // The scorer's own expectation list: only classes this policy weighs, missing first.
        var expected = RiskScorer.MissingScannerExpectations(weights, i)
            .Where(e => e.Weight > 0)
            .OrderBy(e => e.Ran)
            .ThenBy(e => e.Key, StringComparer.Ordinal)
            .Select(e => (IAgentCategoryItem)new AgentScannerClass(e.Key, e.Weight, e.Ran))
            .ToArray();
        var missing = expected.Count(e => !((AgentScannerClass)e).Ran);

        var receipts = await query.ReceiptsAsync(projectId, null, ct);

        // Not a count of the list: the items are every expected class, ran or not, and the
        // sub-score is the missing classes' share of the weight — 'missing' in the inputs.
        return new CategoryList("scannerClass", expected,
            new Dictionary<string, object?> { ["expected"] = expected.Length, ["missing"] = missing },
            ScorerCounted: null,
            Summary: new
            {
                receipts = receipts.Select(r => new { scanner = r.Scanner.ToString(), r.Status, r.ToolName, r.CompletedAt }).ToArray(),
            },
            Note: missing > 0
                ? "A class is missing when nothing of it produced evidence on this build: a succeeded scan "
                  + "receipt (for sbom, an SBOM or an SBOM/SCA receipt; for coverage, a coverage report). The "
                  + "remedy is the pipeline, not the code."
                : null);
    }

    private static async Task<CategoryList> BaseImageListAsync(
        CategoryFindingsQuery query, Guid projectId, RiskInputs i, RiskPolicyConfig policy, CancellationToken ct)
    {
        var images = await query.ContainerImagesAsync(projectId, null, ct);
        var items = images
            .Select(x => (IAgentCategoryItem)new AgentContainerImage(
                x.Reference, x.Digest, x.BaseImageReference, x.BaseImageCreatedAt, x.BaseImageAgeInDays, x.OsFamily, x.OsVersion))
            .ToArray();

        return new CategoryList("image", items,
            new Dictionary<string, object?>
            {
                ["inspected"] = i.RanImageInspect, ["baseImageAgeDays"] = i.BaseImageAgeDays,
                ["graceDays"] = Weight(policy, RiskCategoryNames.BaseImageAge, "graceDays", 90),
                ["ceilingDays"] = Weight(policy, RiskCategoryNames.BaseImageAge, "ceilingDays", 365),
            },
            ScorerCounted: null,
            Summary: null,
            Note: !i.RanImageInspect
                ? "No container image was inspected on this build. An unknown base image scores zero here "
                  + "by design — the gate, not the score, is where nobody-looked shows."
                : i.BaseImageAgeDays is null
                    ? "Images were inspected but none names its base image (the OCI base annotation is absent), "
                      + "so the age is unknown and scores zero."
                    : "The score uses the WORST image's base age, measured when it was inspected: no points up "
                      + "to graceDays, rising to the full category at ceilingDays. Rebuild on a newer base.");
    }

    private static double Weight(RiskPolicyConfig policy, string category, string key, double fallback) =>
        policy.Categories.TryGetValue(category, out var cat) && cat.Weights.TryGetValue(key, out var w) ? w : fallback;

    private static string? FirstLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var line = text.Split('\n', 2)[0].TrimEnd('\r');
        return line.Length > 500 ? line[..500] + "…" : line;
    }

    /// <summary>One category's list, before paging, with the scorer's figures it is checked against.</summary>
    private sealed record CategoryList(
        string ItemKind,
        IReadOnlyList<IAgentCategoryItem> Items,
        IReadOnlyDictionary<string, object?> ScorerInputs,
        int? ScorerCounted,
        object? Summary = null,
        string? Note = null);

    /// <summary>
    /// The last few canonical builds, scored and gated (TFND-237).
    ///
    /// Priority on this surface is mostly temporal, and a flat list of open
    /// findings carries no time at all. A finding introduced by the commit
    /// under review is a different task from one that has been open for six
    /// months and is already somebody's POA&amp;M item, and an agent cannot tell
    /// them apart from severity.
    ///
    /// Reuses the hub's history rather than scoring builds again here. It is
    /// the expensive read on this surface — six builds means six RiskInputs
    /// builds and six scorer passes — which is why the hub caps it at six and
    /// why this does not offer a way to ask for more.
    /// </summary>
    public async Task<AgentBuildHistory?> BuildsAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var project = await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId)
            .Select(p => new Projects.ProjectRef(
                p.ClientId, p.Client!.Name, p.Id, p.Name, p.RiskPolicyId, p.GatesConfig))
            .SingleOrDefaultAsync(ct);
        if (project is null) return null;

        var hub = await _hub.LoadAsync(project, commitSha: null, ct);
        if (hub is null)
        {
            return new AgentBuildHistory(projectId, [], Unavailable:
                "This project has no canonical build yet, so there is no history. A project "
                + "registered but never scanned is this state, and it is not a healthy one.");
        }

        // No canonical filter here any more: TFND-244 moved it into the hub, so
        // hub.History is canonical by construction and matches the gate. A
        // second filter would be a second definition of "the build", which is
        // the defect that ticket was.
        var builds = hub.History
            .Select(b => new AgentBuild(
                b.CommitSha, b.Branch, b.VersionString, b.IngestedAt,
                Math.Round(b.Score, 1),
                b.Delta is { } d ? Math.Round(d, 1) : null,
                b.CoveragePercent is { } cov ? Math.Round(cov, 1) : null,
                b.Gates.ClearToShip, b.Gates.Blocking, b.Gates.Enabled))
            .ToArray();

        return new AgentBuildHistory(projectId, builds, Unavailable: null);
    }

    /// <summary>
    /// The finding identities carried by the canonical build immediately BEFORE
    /// the one being examined, or null when there is no such build (TFND-237).
    ///
    /// Anchored on the examined commit rather than always on the head's
    /// predecessor. Asking about a historical commit and diffing it against the
    /// head's predecessor would, for that commit, compare a build with itself
    /// and report every finding as not-introduced — a meaningless answer in the
    /// shape of a real one.
    ///
    /// "Canonical" is defined the same way the gate defines it — main or master,
    /// no pull-request ref — because an agent comparing against a different set
    /// of builds than the gate judges would attribute findings to the wrong
    /// change. If that definition moves, both move together or the drift is a
    /// bug.
    ///
    /// Null rather than an empty set when there is no earlier build. Empty would
    /// say "the previous build had no findings", which reads as every finding
    /// being newly introduced — the wrong answer, asserted confidently, on
    /// exactly the project where nobody has history to check it against.
    /// </summary>
    private async Task<HashSet<string>?> PriorBuildHashesAsync(
        Guid projectId, string? examinedCommit, CancellationToken ct)
    {
        // Commits with evidence only, dated by it (TFND-299) — the gate's definition.
        var commits = await _db.ComponentVersions.AsNoTracking()
            .Evidenced()
            .Where(v => v.ProjectId == projectId
                     && v.PullRequestRef == null
                     && (v.BranchName == null || v.BranchName == "main" || v.BranchName == "master"))
            .GroupBy(v => v.CommitSha ?? v.VersionString)
            .Select(g => new { Commit = g.Key, Latest = g.Max(v => v.CreatedAt) })
            .OrderByDescending(g => g.Latest)
            .ToArrayAsync(ct);

        // The examined commit may not be canonical at all — a caller can name a
        // pull-request build. There is no "the build before" a branch build, so
        // attribution is refused rather than answered against main's history.
        var at = examinedCommit is null
            ? 0
            : Array.FindIndex(commits, c => c.Commit == examinedCommit);
        if (at < 0) return null;

        if (at + 1 >= commits.Length) return null;

        var prior = commits[at + 1].Commit;

        var hashes = await (
            from f in _db.Findings.AsNoTracking()
            join cv in _db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
            where cv.ProjectId == projectId && (cv.CommitSha ?? cv.VersionString) == prior
            select f.Hash).Distinct().ToArrayAsync(ct);

        return hashes.ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>
    /// The build ids making up each project's latest canonical commit
    /// (TFND-243).
    ///
    /// A commit can produce several builds — one per flavor (net10, web,
    /// deployed) — and they are one build of one commit as far as any reader is
    /// concerned, so all of a commit's ids come back together. Scoring and
    /// gating treat a commit as the unit for the same reason.
    ///
    /// "Canonical" is main or master with no pull-request ref, matching
    /// <see cref="GateDecisionService"/>. Projects with no canonical build at
    /// all contribute no ids, which reads downstream as "nothing open on main"
    /// rather than as findings from an unmerged branch.
    /// </summary>
    private async Task<HashSet<Guid>> CanonicalHeadsAsync(
        IReadOnlyCollection<Guid> projectIds, CancellationToken ct)
    {
        var rows = await _db.ComponentVersions.AsNoTracking()
            .Where(v => projectIds.Contains(v.ProjectId)
                     && v.PullRequestRef == null
                     && (v.BranchName == null || v.BranchName == "main" || v.BranchName == "master"))
            .Select(v => new
            {
                v.Id,
                v.ProjectId,
                Commit = v.CommitSha ?? v.VersionString,
                v.CreatedAt,
                v.TelemetryOnly,
            })
            .ToArrayAsync(ct);

        var heads = new HashSet<Guid>();

        foreach (var perProject in rows.GroupBy(r => r.ProjectId))
        {
            // A commit with evidence, dated by it (TFND-299), matching GateDecisionService.
            var head = perProject
                .GroupBy(r => r.Commit)
                .Where(g => g.Any(r => !r.TelemetryOnly))
                .Select(g => new { Commit = g.Key, Latest = g.Where(r => !r.TelemetryOnly).Max(r => r.CreatedAt) })
                .OrderByDescending(g => g.Latest)
                .FirstOrDefault();

            if (head is null) continue;

            foreach (var row in perProject.Where(r => r.Commit == head.Commit))
                heads.Add(row.Id);
        }

        return heads;
    }

    /// <summary>
    /// Which controls this project owns, inherits, or has ruled out, and which
    /// are still unmapped (TFND-238).
    ///
    /// The surface where an agent is most likely to assert something false if
    /// it cannot read the real answer. A disposition is an AUTHORED human
    /// position — the project is the authority (ADR 0015) and the justification
    /// points at code — not a fact derived from the findings, and an agent that
    /// inferred one from the evidence it can see would be inventing a
    /// compliance claim.
    ///
    /// Capped, and the unmapped controls are never the ones cut. A baseline runs
    /// to several hundred controls; the ones with no assertion are the gap the
    /// no-unmapped meta-gate blocks on, so they are the rows worth a reader's
    /// attention and they sort first.
    /// </summary>
    public async Task<AgentControlCoverage?> ControlsAsync(
        AgentIdentity agent, Guid projectId, ControlDisposition? only, int? limit,
        CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        // Build-independent (capability: null), because an agent asking what a
        // project owns is asking about the project, not about whether the last
        // build happened to be able to produce the evidence. Passing a build's
        // capability here would turn a Gated control into N/A on the strength of
        // one build's shape, which is a different question than the one asked.
        var coverage = await _dispositions.ForProjectAsync(projectId, capability: null, ct);

        if (coverage is null)
        {
            return new AgentControlCoverage(
                projectId, 0, 0, 0, 0, 0, false, [], 0,
                Unavailable:
                "This project has no compliance framework assigned, or the instance has no current "
                + "control catalog, so there are no controls to disposition. That is a setup state, "
                + "not a finding — and it is not the same as having nothing to prove.");
        }

        var rows = coverage.Controls.AsEnumerable();
        if (only is { } wanted) rows = rows.Where(c => c.Disposition == wanted);

        var matching = rows
            // Unmapped first: it is the gap, and a cap that cut it would hide
            // exactly what the reader needs.
            .OrderByDescending(c => c.Disposition == ControlDisposition.Unmapped)
            .ThenBy(c => c.Family, StringComparer.Ordinal)
            .ThenBy(c => c.ControlId, StringComparer.Ordinal)
            .ToArray();

        var take = Math.Clamp(limit ?? 100, 1, 500);

        var controls = matching
            .Take(take)
            .Select(c => new AgentControl(
                c.ControlId, c.Title, c.Family, c.Disposition.ToString(), c.Detail, c.Source,
                c.Overridden))
            .ToArray();

        return new AgentControlCoverage(
            projectId, coverage.InScope, coverage.Gated, coverage.Inherited,
            coverage.NotApplicable, coverage.Unmapped, coverage.Complete,
            controls, matching.Length, Unavailable: null);
    }

    /// <summary>
    /// Open POA&amp;M items, and the findings they cover (TFND-238).
    ///
    /// The answer to "why is this still open". A finding on a POA&amp;M has an
    /// owner, a scheduled date and somebody's plan attached; proposing a fix for
    /// it is not wrong, but presenting it as unaddressed is. Past-due items are
    /// marked, because a plan whose date has passed is a different state from a
    /// plan in progress and the remedy is somebody's attention rather than code.
    /// </summary>
    public async Task<AgentPoamBoard?> PoamsAsync(
        AgentIdentity agent, Guid projectId, DateTimeOffset asOf, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var board = await _poams.BoardAsync(projectId, asOf, ct);

        var items = board.Items
            .Select(i => new AgentPoamItem(
                i.Id, i.Title, i.WeaknessDescription, i.Severity, i.Status.ToString(),
                i.Owner, i.ScheduledCompletionDate, i.CreatedAt, i.ClosedAt, i.PastDue,
                i.LinkCount, i.ControlIds))
            .ToArray();

        return new AgentPoamBoard(
            projectId, items,
            board.Stats.Open, board.Stats.InProgress, board.Stats.Completed,
            board.Stats.RiskAccepted, board.Stats.PastDue, board.Stats.Unscheduled);
    }

    /// <summary>
    /// ADR-conformance verdicts for the latest build (TFND-238).
    ///
    /// A second finding pipeline — claims checked against the project's own
    /// architecture decisions (ADR 0012) rather than rules a scanner shipped —
    /// and the one an agent most needs to read before changing structural code,
    /// because the thing it is about to do may be the thing an ADR forbids.
    ///
    /// Dispositioned verdicts are included and marked. A Fail somebody has
    /// already accepted with a justification is settled, and re-raising it is
    /// the same mistake as re-raising a suppressed finding.
    /// </summary>
    public async Task<AgentConformance?> ConformanceAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var report = await _conformance.ForProjectAsync(projectId, commitSha: null, ct);

        if (report is null)
        {
            return new AgentConformance(
                projectId, null, null, 0, 0, 0, 0, 0, [],
                Unavailable:
                "No ADR-conformance run has been ingested for this project. Absence of verdicts is "
                + "not conformance — nothing has been checked.");
        }

        var findings = report.Findings
            .Select(f => new AgentConformanceFinding(
                f.AdrRef, f.RuleId, f.Claim, f.Verdict.ToString(), f.Method.ToString(),
                f.CodeEvidence, f.Location, f.ControlRefs, f.Blocks,
                f.Dispositioned, f.DispositionJustification))
            // Blocking first, then undispositioned: the work, then the record.
            .OrderByDescending(f => f.Blocks)
            .ThenBy(f => f.Dispositioned)
            .ThenBy(f => f.AdrRef, StringComparer.Ordinal)
            .ToArray();

        return new AgentConformance(
            projectId, report.CommitSha, report.EvaluatedAt,
            report.Pass, report.Fail, report.Unknown, report.Error, report.Dispositioned,
            findings, Unavailable: null);
    }

    /// <summary>
    /// Tests and coverage for the latest canonical build (TFND-239).
    ///
    /// What an agent should read before it changes code: whether the area it is
    /// about to touch is tested at all, and whether the build it is working from
    /// was green. A fix shipped into a red build is indistinguishable, in the
    /// next report, from the thing that was already broken.
    ///
    /// Coverage here is the build-level roll-up. Per-file coverage is not
    /// surfaced: it exists only for files a coverage report happened to include,
    /// and a partial map presented as a map is worse than none.
    ///
    /// The quality-gate verdict rides along (TFND-311) so the tool can say when
    /// it arrived without a source — which server attested it is part of the
    /// evidence, and a missing one has to read as missing.
    /// </summary>
    public async Task<AgentQuality?> QualityAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var heads = await CanonicalHeadsAsync([projectId], ct);
        if (heads.Count == 0)
        {
            return new AgentQuality(projectId, null, null, null, null,
                Unavailable: "This project has no canonical build, so there is nothing to report.");
        }

        var commit = await _db.ComponentVersions.AsNoTracking()
            .Where(v => heads.Contains(v.Id))
            .Select(v => v.CommitSha)
            .FirstOrDefaultAsync(ct);

        var tests = await _db.TestRunReports.AsNoTracking()
            .Where(t => heads.Contains(t.ComponentVersionId))
            .OrderByDescending(t => t.IngestedAt)
            .Select(t => new AgentTestRun(
                t.ToolName, t.TotalCount, t.PassedCount, t.FailedCount, t.SkippedCount,
                t.InconclusiveCount, t.CompletedAt))
            .FirstOrDefaultAsync(ct);

        var coverage = await _db.CoverageReports.AsNoTracking()
            .Where(c => heads.Contains(c.ComponentVersionId))
            .OrderByDescending(c => c.IngestedAt)
            .Select(c => new AgentCoverage(
                c.ToolName, c.SequenceCoverage, c.BranchCoverage,
                c.CoveredSequences, c.TotalSequences, c.IngestedAt))
            .FirstOrDefaultAsync(ct);

        // TFND-311: the attested quality-gate verdict, with its source normalised — a blank
        // source is null ("not stated"), never "", so the tool can say so rather than pass on
        // an empty string an agent would read as a server name.
        var gate = await _db.QualityGateResults.AsNoTracking()
            .Where(g => heads.Contains(g.ComponentVersionId))
            .OrderByDescending(g => g.ObservedAt)
            .Select(g => new AgentQualityGate(g.Status, g.Source, g.AnalysisId, g.ObservedAt))
            .FirstOrDefaultAsync(ct);
        if (gate is not null) gate = gate with { Source = QualityGateResult.StatedSource(gate.Source) };

        return new AgentQuality(projectId, commit, tests, coverage, gate,
            // Said rather than left as two nulls. "No tests ran" and "tests ran
            // and passed" are opposite facts, and an absent report is the first.
            Unavailable: tests is null && coverage is null
                ? "Neither a test report nor a coverage report was ingested for this build. That is "
                  + "not a passing build — it is an unmeasured one."
                : null);
    }

    /// <summary>
    /// Packages whose license nobody could classify (TFND-239).
    ///
    /// Instance-wide work, surfaced per project because the project is what the
    /// agent has a scope for. A license is a global FACT about a package
    /// (ADR 0017) — attesting to one is a human act, but gathering the evidence
    /// for it is exactly the legwork an agent is good at, and the unresolved
    /// list is where that legwork starts.
    ///
    /// Deliberately only the unknowns. The resolved map is this instance's
    /// position on hundreds of packages and an agent does not need to read it to
    /// do the one thing it can usefully do here.
    /// </summary>
    public async Task<AgentLicenseWorklist?> LicenseWorklistAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        var overview = await _categories.LicenseOverviewAsync(projectId, commitSha: null, ct);

        if (overview is null)
        {
            return new AgentLicenseWorklist(projectId, [], 0, 0, 0,
                Unavailable: "This project has no SBOM, so there are no package licenses to classify.");
        }

        var unknowns = overview.Unknowns
            .Select(u => new AgentUnresolvedLicense(u.Purl, u.Name, u.Version, u.DeclaredLicense))
            .OrderBy(u => u.Purl, StringComparer.Ordinal)
            .ToArray();

        return new AgentLicenseWorklist(
            projectId, unknowns, overview.TotalComponents, overview.DeniedCount,
            overview.ResolvedApplied, Unavailable: null);
    }

    /// <summary>
    /// Repository and organisation posture observations (TFND-239 / TFND-212).
    ///
    /// Control evidence that is not a scanner result: branch protection, whether
    /// reviews are required, signed commits, org 2FA. An agent cannot remediate
    /// most of it — these are settings a person changes — so the value is in not
    /// proposing code for a control that is failing because of a checkbox.
    ///
    /// Reports its own absence clearly, because the producer is upstream work
    /// (TAM-290) and "nothing observed" will be the normal answer until it ships.
    /// An unobserved check is not a passing check.
    /// </summary>
    public async Task<AgentPosture?> PostureAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;

        var projects = await VisibleIdsAsync(agent, ct);
        if (!projects.Contains(projectId)) return null;

        // One row per check, enforced by a unique index on (ProjectId, CheckId):
        // an observation is upserted, so this table holds current state and not
        // a history. Worth stating, because the obvious defensive thing here —
        // group by check and take the latest — would be dead code implying a
        // history that does not exist.
        var latest = await _db.PostureObservations.AsNoTracking()
            .Where(o => o.ProjectId == projectId)
            .OrderBy(o => o.CheckId)
            .Select(o => new AgentPostureCheck(
                o.CheckId, o.Status.ToString(), o.Detail, o.Source, o.ObservedAt))
            .ToArrayAsync(ct);

        return new AgentPosture(projectId, latest,
            Unavailable: latest.Length == 0
                ? "No posture observation has been reported for this project. The producer that "
                  + "reports branch protection, review requirements and org 2FA is upstream work, "
                  + "so this is the expected answer for now — and an unobserved check is not a "
                  + "passing one."
                : null);
    }

    // ---- Scope --------------------------------------------------------------

    /// <summary>
    /// The policy in force for a project, and which layer imposed each part of
    /// it (TFND-251).
    ///
    /// Unconditional: reading a policy reveals no evidence and changes nothing,
    /// and an agent that cannot read the policy cannot explain a verdict it is
    /// already allowed to see.
    ///
    /// Provenance is the point. ADR 0007 carries the imposing layer through the
    /// merge, and "this threshold is the template's, you cannot loosen it here"
    /// is the sentence that stops an agent proposing an impossible edit — or
    /// reporting a successful one after a write the merge discarded.
    ///
    /// Reports the enforcement lock too, because that decides whether the edit
    /// tools work at all. An agent that can read the lock does not have to
    /// discover it by failing.
    /// </summary>
    public async Task<AgentPolicy?> PolicyAsync(
        AgentIdentity agent, Guid projectId, CancellationToken ct = default)
    {
        if (Denied(agent) is not null) return null;
        if (!await _scope.ReachesAsync(agent, projectId, ct)) return null;

        var own = await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId)
            .Select(p => p.GatesConfig)
            .SingleOrDefaultAsync(ct);

        var merged = await _policy.ForProjectAsync(projectId, ct);
        var effectiveMode = await _enforcement.ForProjectAsync(projectId, ct);

        // Every well-known gate, including the ones nothing turns on. An agent
        // told only about the enabled gates cannot tell "this instance does not
        // gate on DAST" from "DAST passes", and those lead to opposite advice.
        var gates = GateEvaluator.WellKnownGateKeys
            .Select(key =>
            {
                merged.Gates.TryGetValue(key, out var winner);

                // Declared with an initializer because the null-conditional
                // below may not run, and an out parameter on a call that never
                // happens is not assigned.
                GateConfig? projectValue = null;
                own?.Gates.TryGetValue(key, out projectValue);

                return new AgentPolicyGate(
                    key,
                    GateEvaluator.Label(key),
                    GateEvaluator.Describe(key),
                    winner?.Enabled ?? false,
                    winner?.Threshold,
                    Policy.GateService.TakesThreshold(key),
                    // Null when no layer sets it at all — nothing imposed it, so
                    // naming a source would invent one.
                    winner is null ? null : winner.Source,
                    projectValue?.Enabled,
                    projectValue?.Threshold);
            })
            .OrderByDescending(g => g.Enabled)
            .ThenBy(g => g.Key, StringComparer.Ordinal)
            .ToArray();

        return new AgentPolicy(
            projectId,
            gates,
            effectiveMode.ToString(),
            own?.EnforcementMode?.ToString(),
            merged.Mode is { } m ? m.Source : null,
            _lock.ConfigLocked,
            merged.RequiredScanners.Select(s => new AgentSourcedValue(s.Value, s.Source)).ToArray(),
            merged.DeniedLicenses.Select(d => new AgentSourcedValue(d.Value, d.Source)).ToArray(),
            merged.PoamDeadlineDays
                .Select(kv => new AgentPoamDeadline(kv.Key, kv.Value.Value, kv.Value.Source))
                .OrderBy(d => d.Severity, StringComparer.Ordinal)
                .ToArray());
    }

    // The scoping rule moved to AgentScope at TFND-251, when reads stopped being
    // the only thing an agent can do. These two stay as delegations so the
    // call sites below are unchanged — the rule is shared, not copied.
    private string? Denied(AgentIdentity agent) => _scope.DeniedRead(agent);

    private IQueryable<Project> Visible(AgentIdentity agent) => _scope.Visible(agent);

    private Task<HashSet<Guid>> VisibleIdsAsync(AgentIdentity agent, CancellationToken ct) =>
        _scope.VisibleIdsAsync(agent, ct);

    /// <summary>
    /// Lines around the flagged one, from FindingCodeQuery — the same lookup the triage row uses
    /// (TFND-277, closing the follow-up TFND-276 flagged).
    ///
    /// This used to exact-match the path against the NEWEST build's coverage, whatever build the
    /// finding came from: a runner-absolute SARIF path never matched, and when one did, the lines
    /// came from a different tree than the scanner read. Now: the build's own captured context,
    /// else the same commit's coverage copy (wider when asked), and never a secret finding's lines.
    /// A bare snippet is not context — the detail carries the snippet already — so that answers null.
    /// </summary>
    private async Task<AgentCodeContext?> ContextAsync(
        Guid projectId, Guid findingId, int radius, CancellationToken ct)
    {
        var code = await new Code.FindingCodeQuery(_db).LoadAsync(projectId, findingId, Math.Clamp(radius, 0, 200), ct);
        if (code is not { Origin: Code.CodeOrigin.Ingested or Code.CodeOrigin.CoverageSource, Lines.Count: > 0 })
            return null;

        // The starting line number travels with the text. Without it an agent
        // has to guess the offset to quote a line number back, and it will
        // guess wrong on exactly the files where the window was clamped.
        return new AgentCodeContext(code.Lines[0].Number, string.Join('\n', code.Lines.Select(l => l.Text)));
    }
}

// ---- Shapes -----------------------------------------------------------------

public sealed record AgentScopeNode(string Client, Guid ProjectId, string Project);

public sealed record AgentFindingsFilter(
    Severity? Severity = null, ScannerKind? Scanner = null, string? CommitSha = null,
    string? PathContains = null, int? Limit = null);

public sealed record AgentFinding(
    Guid Id, ScannerKind Scanner, string RuleId, Severity Severity, string Title,
    string? FilePath, int? Line, string? Purl,
    /// <summary>
    /// When THIS BUILD first saw it, which is not the finding's age (TFND-237).
    ///
    /// Ingest keys findings per (build, scanner), so a finding that has been
    /// present for a year gets a fresh row — and a fresh FirstSeen — on every
    /// build it survives. Reporting this as "open since" is wrong, and wrong in
    /// the direction that makes old problems look new.
    ///
    /// Use <see cref="FirstSeenInProject"/> for age, and
    /// <see cref="IntroducedInThisBuild"/> for "did this change cause it".
    /// </summary>
    DateTimeOffset FirstSeen,
    /// <summary>
    /// The earliest this finding's identity was seen anywhere in the project —
    /// its real age. Computed across builds by hash (TFND-237).
    /// </summary>
    DateTimeOffset FirstSeenInProject,
    /// <summary>
    /// Absent from the previous canonical build, present in this one: the
    /// change under review introduced it (TFND-237).
    ///
    /// Null, not false, when there is no previous canonical build to compare
    /// against. On a project's first build everything is new in one sense and
    /// nothing is attributable in the sense that matters, and false would be a
    /// claim this surface cannot support.
    /// </summary>
    bool? IntroducedInThisBuild);

/// <summary>
/// Findings plus what was NOT returned. <see cref="Truncated"/> exists so an
/// agent can say "at least 5,000" instead of "200".
/// </summary>
public sealed record AgentFindingsPage(
    IReadOnlyList<AgentFinding> Findings, int Total, bool Truncated, string? Refusal)
{
    public static AgentFindingsPage Empty { get; } = new([], 0, false, null);

    public static AgentFindingsPage Refused(string reason) => new([], 0, false, reason);
}

public sealed record AgentFindingDetail(
    Guid Id, ScannerKind Scanner, string RuleId, Severity Severity, string Title,
    string? Description, string? FilePath, int? Line, string? Snippet, string? Purl,
    string? CommitSha, string Version,
    DateTimeOffset FirstSeen, DateTimeOffset LastSeen, AgentCodeContext? Context);

public sealed record AgentCodeContext(int FirstLine, string Text);

/// <summary>
/// The release decision for a build (TFND-236).
///
/// Carries the verdict AND the build it belongs to. A verdict without the
/// commit that produced it is the one shape an agent can most easily misreport:
/// it will have changed the code since, and "the gate passes" said about a
/// build that no longer reflects the tree is a false statement with this
/// product's name on it.
/// </summary>
public sealed record AgentGateDecision(
    Guid ProjectId,
    string? CommitSha,
    string? VersionString,
    DateTimeOffset? BuiltAt,
    /// <summary>"Advisory" or "Enforcing" — whether a blocking gate actually stops a release.</summary>
    string? EnforcementMode,
    /// <summary>Why there is no verdict, when there is none. Null when the rest is populated.</summary>
    string? Unavailable,
    IReadOnlyList<AgentGateRow> Gates,
    bool? ClearToShip,
    int? Blocking,
    double? Score,
    string? Band);

/// <summary>
/// One gate's verdict. <see cref="Observed"/> and <see cref="Reason"/> are the
/// evaluator's own strings, passed through verbatim — the same text the CLI
/// gate prints, so an agent and the pipeline cannot describe one failure two
/// ways.
/// </summary>
public sealed record AgentGateRow(
    string Key,
    /// <summary>Pass, Fail, Unknown, Error or NotApplicable (ADR 0001's four-valued verdict, plus N/A).</summary>
    string Verdict,
    bool Blocks,
    string Observed,
    double? Threshold,
    string? Reason);

/// <summary>
/// The score, and what produced it (TFND-236).
/// </summary>
public sealed record AgentScore(
    Guid ProjectId,
    string? CommitSha,
    string? VersionString,
    double? Score,
    string? Band,
    double? PriorScore,
    /// <summary>Points moved since the previous canonical build. Positive is worse.</summary>
    double? DeltaPoints,
    /// <summary>The scoring policy this came from, so an agent names it rather than implying a universal scale.</summary>
    string? PolicyName,
    IReadOnlyList<AgentScoreCategory> Categories,
    string? Unavailable);

/// <summary>
/// One category's share of the score.
/// </summary>
public sealed record AgentScoreCategory(
    string Key,
    bool Enabled,
    /// <summary>Points this category can cost at full saturation under this policy.</summary>
    double EffectiveMax,
    /// <summary>0..1 — how far toward its ceiling this category is.</summary>
    double SubScore,
    /// <summary>Points it is actually costing. This is the number that says where the work is.</summary>
    double Contribution,
    /// <summary>
    /// At its ceiling: more findings of this class cannot raise the score, and
    /// fixing one cannot lower it until the count drops below the clamp.
    /// </summary>
    bool Saturated);

// ---- One category's worklist (TFND-317) -------------------------------------

/// <summary>What get_score_category was asked: a category key, optionally a canonical commit, a
/// text filter, a component purl for the staleness closure, and a page.</summary>
public sealed record AgentCategoryRequest(
    string? Category,
    string? CommitSha = null,
    string? Contains = null,
    string? Purl = null,
    int? Limit = null,
    int? Offset = null);

/// <summary>
/// The items behind one score category for one scored build (TFND-317), with the category's
/// figures and the scorer's own inputs from the same pass.
///
/// <see cref="Total"/> is the whole list; <see cref="Matching"/> is what the text filter kept;
/// <see cref="Items"/> is one page of that. <see cref="ScorerCounted"/> is the count the
/// sub-score was computed from, null for a category that is not a count (coverage, base image).
/// </summary>
public sealed record AgentCategoryDetail(
    Guid ProjectId,
    string? CommitSha,
    string? VersionString,
    string? PolicyName,
    string? Category,
    AgentScoreCategory? Figures,
    IReadOnlyDictionary<string, object?>? ScorerInputs,
    int? ScorerCounted,
    string? ItemKind,
    IReadOnlyList<IAgentCategoryItem> Items,
    int Total,
    int Matching,
    int Offset,
    object? Summary,
    IReadOnlyList<AgentClosureComponent>? Closure,
    string? Note,
    /// <summary>Why there is no score to explain, when there is none.</summary>
    string? Unavailable,
    /// <summary>The request was wrong (an unknown category key). Said, with what would be right.</summary>
    string? Refusal)
{
    public static AgentCategoryDetail Refused(Guid projectId, string reason) =>
        new(projectId, null, null, null, null, null, null, null, null, [], 0, 0, 0, null, null, null, null, reason);

    public static AgentCategoryDetail Unscored(Guid projectId, string category, string why) =>
        new(projectId, null, null, null, category, null, null, null, null, [], 0, 0, 0, null, null, null, why, null);
}

/// <summary>
/// One row of a category's list. <see cref="MatchText"/> is what the 'contains' filter searches —
/// a method rather than a property so it is never serialized into the answer.
/// </summary>
public interface IAgentCategoryItem
{
    string MatchText();
}

/// <summary>An open finding the category counts. Detail and code context are get_finding's.</summary>
public sealed record AgentCategoryFinding(
    Guid Id, string Scanner, string RuleId, string Severity, string Title,
    string? FilePath, int? Line, string? SubCategory) : IAgentCategoryItem
{
    public string MatchText() => $"{Scanner} {RuleId} {Title} {FilePath} {SubCategory}";
}

/// <summary>A known CVE on an SBOM component, not taken out of the score by VEX.</summary>
public sealed record AgentCategoryCve(
    string AdvisoryId, string Severity, string Package, string Version, string? Purl,
    double? Cvss, string? FixedIn, string? ReferenceUrl) : IAgentCategoryItem
{
    public string MatchText() => $"{AdvisoryId} {Package} {Purl}";
}

/// <summary>
/// An SBOM component with a newer version available (outdated), and whether that newer release
/// itself shipped over 180 days ago (<see cref="Stale"/>).
/// </summary>
public sealed record AgentStaleComponent(
    string Name, string Version, string? LatestVersion,
    /// <summary>Days since the newer version was released, when the registry said.</summary>
    int? LatestReleaseAgeDays,
    bool Stale, string Purl) : IAgentCategoryItem
{
    public string MatchText() => $"{Name} {Purl}";

    // TFND-320: what an agent planning the upgrade needs beside the version numbers.
    /// <summary>The producer's word: outside every shipping project's closure. Scored at the policy's
    /// sbomStaleness devFactor of a runtime package (TFND-321; 0.25 unless the policy says).</summary>
    public bool DevDependency { get; init; }
    /// <summary>The project depends on it itself. Null when the SBOM records no graph to say.</summary>
    public bool? Direct { get; init; }
    /// <summary>The direct dependencies whose closure contains it — what to upgrade. Capped.</summary>
    public IReadOnlyList<AgentDependencyRef> PulledInBy { get; init; } = [];
    public int PulledInByTotal { get; init; }
    /// <summary>When the version in use was released — how far behind it really is.</summary>
    public DateTimeOffset? CurrentReleasedAt { get; init; }
    public int? CurrentReleaseAgeDays { get; init; }
    public DateTimeOffset? LatestReleasedAt { get; init; }
}

// ---- The outdated rollup (TFND-320) ------------------------------------------------------------

/// <summary>What get_outdated_rollup was asked: an optional client, a text filter, and a page of
/// each list.</summary>
public sealed record AgentRollupRequest(
    Guid? ClientId = null,
    string? Contains = null,
    int? Limit = null,
    int? Offset = null,
    int? DirectLimit = null,
    int? DirectOffset = null);

/// <summary>
/// Outdated packages across the token's scope (TFND-320). <see cref="Projects"/> carries each
/// project's own count — the total get_score_category reports for it; <see cref="Packages"/> and
/// <see cref="DirectDependencies"/> are one page each of the grouped lists.
/// </summary>
public sealed record AgentOutdatedRollup(
    Guid? ClientId,
    int ProjectsInScope,
    int ProjectsRead,
    IReadOnlyList<AgentRollupProject> Projects,
    IReadOnlyList<AgentRollupSkipped> NotScored,
    IReadOnlyList<AgentOutdatedPackage> Packages,
    int PackagesTotal,
    int PackagesMatching,
    int Offset,
    IReadOnlyList<AgentDirectDependencySummary> DirectDependencies,
    int DirectTotal,
    int DirectMatching,
    int DirectOffset,
    /// <summary>Packages at least one project cannot attribute to a direct dependency (a flat SBOM).</summary>
    int Unattributed,
    string? Refusal)
{
    public static AgentOutdatedRollup Refused(string reason) =>
        new(null, 0, 0, [], [], [], 0, 0, 0, [], 0, 0, 0, 0, reason);
}

/// <summary>One project's part: the build scored, and its outdated count — get_score_category's total.</summary>
public sealed record AgentRollupProject(
    Guid ProjectId, string Project, string Client, string? CommitSha, int Outdated, int Stale,
    double Contribution, string? DirectSource)
{
    /// <summary>Of <see cref="Outdated"/>, the dev dependencies — counted by the scorer at the
    /// policy's sbomStaleness devFactor, not in full (TFND-321).</summary>
    public int OutdatedDev { get; init; }
}

/// <summary>A project in scope that contributes nothing, and why.</summary>
public sealed record AgentRollupSkipped(Guid ProjectId, string Project, string Client, string Reason);

/// <summary>
/// One package at one version with one newer version available, across every project that has it.
/// DevDependency is "dev", "runtime" or "mixed"; Direct is "direct", "transitive", "mixed" or
/// "unknown" (no graph). Per-project detail is in <see cref="Projects"/>.
/// </summary>
public sealed record AgentOutdatedPackage(
    string Name, string Ecosystem, string Purl, string Version, string? LatestVersion,
    DateTimeOffset? CurrentReleasedAt, DateTimeOffset? LatestReleasedAt, int? LatestReleaseAgeDays,
    bool Stale, string DevDependency, string Direct,
    IReadOnlyList<string> PulledInBy, int PulledInByTotal,
    int ProjectCount, IReadOnlyList<AgentOutdatedOccurrence> Projects)
{
    public string MatchText() => $"{Name} {Purl} {string.Join(' ', PulledInBy)}";
}

/// <summary>The package in one project: stale, dev, direct and what pulls it in, there.</summary>
public sealed record AgentOutdatedOccurrence(
    Guid ProjectId, string Project, bool Stale, bool DevDependency, bool? Direct, IReadOnlyList<string> PulledInBy);

/// <summary>
/// A direct dependency and the outdated packages an upgrade of it could clear: <see cref="Items"/>
/// is every package version in its closure (itself included when it is outdated), and
/// <see cref="SolelyVia"/> those no other direct dependency pulls in anywhere.
/// </summary>
public sealed record AgentDirectDependencySummary(
    string Name, string Ecosystem, string Purl, IReadOnlyList<string> Versions, string DevDependency,
    bool Outdated, int ProjectCount, int Items, int SolelyVia, IReadOnlyList<string> Packages);

/// <summary>A component that plausibly goes with the one asked about: reachable only through the
/// same top-level dependencies, so one bump or one exemption covers both.</summary>
public sealed record AgentClosureComponent(
    string Name, string Version, string Purl,
    /// <summary>The component asked about.</summary>
    bool Asked,
    bool Outdated, bool AlreadyExempt,
    /// <summary>The top-level dependencies it hangs off.</summary>
    string Via);

/// <summary>A source file (or a module ingested without per-file detail) with uncovered code.</summary>
public sealed record AgentCoverageGap(
    string Path, string Module, double SequencePercent, int CoveredSequences, int TotalSequences,
    int Uncovered) : IAgentCategoryItem
{
    public string MatchText() => $"{Path} {Module}";
}

/// <summary>A failed test case, with the first line of its message.</summary>
public sealed record AgentTestFailure(
    string Assembly, string ClassName, string Name, string? Message) : IAgentCategoryItem
{
    public string MatchText() => $"{Assembly} {ClassName} {Name}";
}

/// <summary>A package that costs licence points: Denied, StrongCopyleft or Unknown under this policy.</summary>
public sealed record AgentLicensePackage(
    string Purl, string Name, string Version, string? License, string Tier) : IAgentCategoryItem
{
    public string MatchText() => $"{Name} {Purl} {License}";
}

/// <summary>A scanner class the missingScanners category expects, its weight, and whether it ran.</summary>
public sealed record AgentScannerClass(string Class, double Weight, bool Ran) : IAgentCategoryItem
{
    public string MatchText() => Class;
}

/// <summary>A container image this build produced, with its base image's age at inspection.</summary>
public sealed record AgentContainerImage(
    string Reference, string? Digest, string? BaseImageReference, DateTimeOffset? BaseImageCreatedAt,
    int? BaseImageAgeDays, string? OsFamily, string? OsVersion) : IAgentCategoryItem
{
    public string MatchText() => $"{Reference} {BaseImageReference}";
}

/// <summary>
/// Recent canonical builds, newest first (TFND-237).
/// </summary>
public sealed record AgentBuildHistory(
    Guid ProjectId,
    IReadOnlyList<AgentBuild> Builds,
    string? Unavailable);

public sealed record AgentBuild(
    string CommitSha,
    string? Branch,
    string VersionString,
    DateTimeOffset IngestedAt,
    double Score,
    /// <summary>Points moved against the build before it. Null on the oldest row shown.</summary>
    double? DeltaPoints,
    double? CoveragePercent,
    bool ClearToShip,
    int Blocking,
    int GatesEnabled);

public sealed record AgentDependencyGraph(
    Guid ProjectId, string? CommitSha, string? Tool, DateTimeOffset CapturedAt,
    IReadOnlyList<AgentPackage> Packages, IReadOnlyList<AgentDependencyEdge> Edges)
{
    /// <summary>How "direct" was decided (TFND-320): sbomRoot, noIncomingEdge or none.</summary>
    public string DirectSource { get; init; } = DependencyRoles.SourceNone;
    /// <summary>Every package in the SBOM; <see cref="Packages"/> is one page of them.</summary>
    public int TotalPackages { get; init; }
    /// <summary>Every edge in the SBOM; <see cref="Edges"/> is the ones into this page's packages.</summary>
    public int TotalEdges { get; init; }
    public int Offset { get; init; }
}

public sealed record AgentPackage(
    string Purl, string Name, string Version, string? License, string? Kind,
    string? LatestVersion, IReadOnlyList<string> Advisories)
{
    /// <summary>The producer's word: outside every shipping project's closure (test, build, analyzer).</summary>
    public bool DevDependency { get; init; }
    /// <summary>The project depends on it itself. Null when the SBOM records no graph to say.</summary>
    public bool? Direct { get; init; }
    /// <summary>The direct dependencies whose closure contains it — the things to upgrade. Capped.</summary>
    public IReadOnlyList<AgentDependencyRef> PulledInBy { get; init; } = [];
    public int PulledInByTotal { get; init; }
    /// <summary>When the version in use was released, when the registry said.</summary>
    public DateTimeOffset? CurrentReleasedAt { get; init; }
    /// <summary>When the newest version was released, when the registry said.</summary>
    public DateTimeOffset? LatestReleasedAt { get; init; }
}

/// <summary>A direct dependency, named so an agent can act on it.</summary>
public sealed record AgentDependencyRef(string Name, string Version, string Purl);

public sealed record AgentDependencyEdge(string ParentPurl, string ChildPurl);

// ---- Compliance (TFND-238) --------------------------------------------------

/// <summary>
/// A project's control dispositions and the roll-up over them (TFND-238).
/// </summary>
public sealed record AgentControlCoverage(
    Guid ProjectId,
    int InScope,
    int Gated,
    int Inherited,
    int NotApplicable,
    /// <summary>Controls with no assertion at all — the gap the no-unmapped meta-gate blocks on.</summary>
    int Unmapped,
    /// <summary>Every in-scope control has a disposition.</summary>
    bool Complete,
    IReadOnlyList<AgentControl> Controls,
    /// <summary>How many matched the filter, which may exceed what was returned.</summary>
    int Matching,
    string? Unavailable);

/// <summary>
/// One control's disposition.
///
/// <see cref="Detail"/> is the gate labels for a Gated control, or the
/// inheritance/N-A justification otherwise — which is where the code reference
/// backing the claim lives (ADR 0015). <see cref="Source"/> names the policy
/// layer that supplied the winning assertion.
/// </summary>
public sealed record AgentControl(
    string ControlId,
    string Title,
    string Family,
    /// <summary>Gated, Inherited, NotApplicable or Unmapped.</summary>
    string Disposition,
    string? Detail,
    string? Source,
    /// <summary>
    /// True when this disposition is a reviewed DOWNGRADE of a stricter baseline
    /// default (ADR 0015 §5), approved by someone holding AcceptRisk. An agent must
    /// not read it as an ordinary claim: somebody decided the control is weaker here
    /// than the baseline says, so it is a deliberate, audited exception rather than
    /// evidence the control is covered.
    /// </summary>
    bool Overridden = false);

/// <summary>
/// Open plans of action and milestones, with the roll-up (TFND-238).
/// </summary>
public sealed record AgentPoamBoard(
    Guid ProjectId,
    IReadOnlyList<AgentPoamItem> Items,
    int Open,
    int InProgress,
    int Completed,
    int RiskAccepted,
    int PastDue,
    /// <summary>Items with no scheduled completion date — a plan without a date.</summary>
    int Unscheduled);

public sealed record AgentPoamItem(
    Guid Id,
    string Title,
    string WeaknessDescription,
    Severity Severity,
    string Status,
    /// <summary>
    /// The display name of the person who FILED the item, which is what the
    /// board calls the owner. There is no separate assignee field, so this is
    /// who to ask about it rather than necessarily who is doing it.
    /// </summary>
    string Owner,
    DateTimeOffset? ScheduledCompletionDate,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ClosedAt,
    bool PastDue,
    /// <summary>How many findings this item covers.</summary>
    int LinkedFindings,
    /// <summary>
    /// The 800-53 controls this weakness is in, in the catalog's display form
    /// (TFND-180). The reason an agent can ask "what is outstanding against SC-7"
    /// and get an answer, instead of grepping weakness prose for a control number.
    /// </summary>
    IReadOnlyList<string> ControlIds);

/// <summary>
/// ADR-conformance verdicts for a build (TFND-238 / ADR 0012).
/// </summary>
public sealed record AgentConformance(
    Guid ProjectId,
    string? CommitSha,
    DateTimeOffset? EvaluatedAt,
    int Pass,
    int Fail,
    int Unknown,
    int Error,
    /// <summary>Verdicts somebody has accepted with a justification — settled, not open.</summary>
    int Dispositioned,
    IReadOnlyList<AgentConformanceFinding> Findings,
    string? Unavailable);

public sealed record AgentConformanceFinding(
    string AdrRef,
    string RuleId,
    string Claim,
    /// <summary>Pass, Fail, Unknown or Error.</summary>
    string Verdict,
    /// <summary>Deterministic (a rule) or Semantic (a model read the ADR).</summary>
    string Method,
    string? CodeEvidence,
    string? Location,
    IReadOnlyList<string> ControlRefs,
    bool Blocks,
    bool Dispositioned,
    string? DispositionJustification);

// ---- Quality and supply chain (TFND-239) ------------------------------------

/// <summary>
/// Tests, coverage and the quality-gate verdict for a build (TFND-239, TFND-311).
/// </summary>
public sealed record AgentQuality(
    Guid ProjectId,
    string? CommitSha,
    AgentTestRun? Tests,
    AgentCoverage? Coverage,
    AgentQualityGate? QualityGate,
    string? Unavailable);

/// <summary>
/// The attested quality-gate verdict (TFND-311). <c>Source</c> is the server that
/// attested it, or null when the producer did not state one — never <c>""</c>.
/// </summary>
public sealed record AgentQualityGate(
    string Status,
    string? Source,
    string? AnalysisId,
    DateTimeOffset ObservedAt);

public sealed record AgentTestRun(
    string Tool,
    int Total,
    int Passed,
    int Failed,
    int Skipped,
    int Inconclusive,
    DateTimeOffset CompletedAt);

public sealed record AgentCoverage(
    string Tool,
    double SequencePercent,
    double BranchPercent,
    int CoveredSequences,
    int TotalSequences,
    DateTimeOffset IngestedAt);

/// <summary>
/// Packages whose license nobody could classify (TFND-239 / ADR 0017).
/// </summary>
public sealed record AgentLicenseWorklist(
    Guid ProjectId,
    IReadOnlyList<AgentUnresolvedLicense> Unresolved,
    int TotalComponents,
    /// <summary>Packages whose license this project's policy denies outright.</summary>
    int DeniedCount,
    /// <summary>How many packages the knowledge base already resolved for this build.</summary>
    int ResolvedApplied,
    string? Unavailable);

public sealed record AgentUnresolvedLicense(
    string Purl,
    string Name,
    string Version,
    /// <summary>What the SBOM declared, when it declared something unparseable rather than nothing.</summary>
    string? DeclaredLicense);

/// <summary>
/// Repository and organisation posture (TFND-239 / TFND-212).
/// </summary>
public sealed record AgentPosture(
    Guid ProjectId,
    IReadOnlyList<AgentPostureCheck> Checks,
    string? Unavailable);

public sealed record AgentPostureCheck(
    string CheckId,
    string Status,
    string? Detail,
    /// <summary>What reported it, so a reader can tell an observation from an assumption.</summary>
    string? Source,
    DateTimeOffset ObservedAt);

// ---- Policy (TFND-251) ------------------------------------------------------

/// <summary>
/// The policy in force for a project, with per-value provenance (TFND-251).
/// </summary>
public sealed record AgentPolicy(
    Guid ProjectId,
    IReadOnlyList<AgentPolicyGate> Gates,
    /// <summary>The mode a verdict is actually judged under, after the whole chain resolves.</summary>
    string EffectiveEnforcementMode,
    /// <summary>This project's own override, or null when it inherits.</summary>
    string? ProjectEnforcementOverride,
    /// <summary>Which layer supplied the strictest mode across the merge.</summary>
    string? EnforcementSource,
    /// <summary>
    /// The deployment pins enforcement by configuration. While true, policy
    /// EDIT tooling is closed — reads are not.
    /// </summary>
    bool EnforcementLocked,
    IReadOnlyList<AgentSourcedValue> RequiredScanners,
    IReadOnlyList<AgentSourcedValue> DeniedLicenses,
    IReadOnlyList<AgentPoamDeadline> PoamDeadlines);

/// <summary>
/// One gate's effective configuration, and what this project itself asked for.
///
/// The two are reported separately on purpose. Where an upper layer is stricter,
/// the merge discards the project's value — so an agent comparing
/// <see cref="ProjectEnabled"/> against <see cref="Enabled"/> can see that its
/// own layer is not what is in force, instead of assuming a write took effect.
/// </summary>
public sealed record AgentPolicyGate(
    string Key,
    string Label,
    string Description,
    bool Enabled,
    double? Threshold,
    /// <summary>False for a boolean gate, where a threshold is meaningless.</summary>
    bool HasThreshold,
    /// <summary>
    /// The layer that imposed the winning value — a template, a client, the
    /// archetype, or this project. Null when no layer sets this gate at all.
    /// </summary>
    string? Source,
    /// <summary>What this project's own layer says, or null when it says nothing.</summary>
    bool? ProjectEnabled,
    double? ProjectThreshold);

public sealed record AgentSourcedValue(string Value, string Source);

public sealed record AgentPoamDeadline(string Severity, int Days, string Source);

public sealed record AgentSuppressionState(
    Guid ProjectId,
    IReadOnlyList<AgentSuppression> Suppressions,
    IReadOnlyList<AgentVexStatement> Vex);

public sealed record AgentSuppression(
    Guid Id, SuppressionScope Scope, string? RuleId, string? FilePath, Guid? FindingId,
    string Reason, string Author, ProjectRole AuthorRole,
    DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt, bool Expired,
    /// <summary>
    /// A pre-TFND-132 row: no tenant recorded, so the matcher still applies it
    /// everywhere and nothing says who wrote it. Reason and author are withheld.
    /// </summary>
    bool InstanceWide);

/// <summary>A suppression set that applies to the project (TFND-314). <paramref name="Lapsed"/>: past its review date, so applying nowhere.</summary>
public sealed record AgentSuppressionSet(
    Guid Id, string Name, string Justification, string Owner, DateTimeOffset? ReviewBy, bool Lapsed,
    IReadOnlyList<AgentSuppressionSetEntry> Entries, IReadOnlyList<AgentSuppressionSetAttachment> AttachedVia);

public sealed record AgentSuppressionSetEntry(IReadOnlyList<string> RuleIds, string PathGlob, ScannerKind? Scanner);

/// <summary>How the set reaches the project: attached to the project itself, or to its client.</summary>
public sealed record AgentSuppressionSetAttachment(string Tier, string Reason, DateTimeOffset AttachedAt);

public sealed record AgentVexStatement(
    string AdvisoryId, string Purl, VexStatementStatus Status, VexJustification? Justification,
    string? ImpactStatement, DateTimeOffset CreatedAt);
