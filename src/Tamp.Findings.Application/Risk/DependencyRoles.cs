using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;

namespace Tamp.Findings.Application.Risk;

/// <summary>
/// Where each SBOM component sits in its build's dependency graph (TFND-320): whether the project
/// depends on it directly, and — when it does not — which of the project's direct dependencies pull
/// it in. That direct dependency is the thing a person (or an agent) actually upgrades, so it is the
/// answer to "what do I bump to clear this", where a raw edge list only answers "what is above it".
///
/// ONE computation, shared by every surface that says "direct" or "via": get_dependencies, the
/// sbomStaleness worklist, the cross-project outdated rollup, and the staleness closure the
/// category page suggests VEX statements from. Two walks of the same graph would eventually
/// disagree about what is direct, and the agent would be handed two answers to one question.
///
/// "Direct" comes from one of two places, and which one is reported (<see cref="Sources"/>):
///
/// - <see cref="SourceSbomRoot"/>: the SBOM's own root dependency list — CycloneDX
///   <c>dependencies</c> for <c>metadata.component</c> — recorded at ingest as
///   <see cref="Domain.Entities.SbomComponent.Direct"/>. This is the producer's word, and the only
///   method that can say a package is direct AND transitive at once (a project that references
///   System.Memory itself while a library also pulls it in).
/// - <see cref="SourceNoIncomingEdge"/>: the fallback when no root was recorded — a component
///   nothing in the graph depends on is taken as direct. It cannot see the both-at-once case (such
///   a package reads as transitive), and a producer that lists the project itself as a component
///   makes the project the only "direct" dependency. Said, so nobody mistakes it for the first.
/// - <see cref="SourceNone"/>: the SBOM records no edges and no root, so nothing can be said:
///   Direct is null, never a guessed true for every package.
/// </summary>
public sealed class DependencyRoles
{
    public const string SourceSbomRoot = "sbomRoot";
    public const string SourceNoIncomingEdge = "noIncomingEdge";
    public const string SourceNone = "none";

    private readonly Dictionary<Guid, DependencyRole> _byComponent;

    private DependencyRoles(Dictionary<Guid, DependencyRole> byComponent, IReadOnlyDictionary<Guid, string> sources)
    {
        _byComponent = byComponent;
        Sources = sources;
    }

    public static readonly DependencyRoles Empty = new([], new Dictionary<Guid, string>());

    /// <summary>How "direct" was decided, per SBOM snapshot.</summary>
    public IReadOnlyDictionary<Guid, string> Sources { get; }

    /// <summary>The method, for an answer that spans several snapshots: the one they share, or
    /// "mixed" when the build's SBOMs were recorded differently. Null with no SBOM at all.</summary>
    public string? Source => Sources.Values.Distinct(StringComparer.Ordinal).ToArray() switch
    {
        [] => null,
        [var one] => one,
        _ => "mixed",
    };

    public DependencyRole? For(Guid componentId) => _byComponent.GetValueOrDefault(componentId);

    public IReadOnlyCollection<DependencyRole> All => _byComponent.Values;

    /// <summary>
    /// The top-level dependencies a component hangs off — what the staleness closure (TFND-226)
    /// compares. A direct dependency anchors itself (and, when it is also pulled in, those too); a
    /// component the graph cannot place — a flat SBOM, or one no direct dependency reaches — anchors
    /// only itself, so it never drags strangers into a closure.
    /// </summary>
    public IReadOnlyCollection<Guid> Anchors(Guid componentId)
    {
        if (For(componentId) is not { } role) return [componentId];
        var anchors = role.PulledInBy.Select(p => p.ComponentId).ToHashSet();
        if (role.Direct != false || anchors.Count == 0) anchors.Add(componentId);
        return anchors;
    }

    /// <summary>Every component of these snapshots, placed. One query for nodes, one for edges.</summary>
    public static async Task<DependencyRoles> LoadAsync(
        FindingsDbContext db, IReadOnlyCollection<Guid> snapshotIds, CancellationToken ct = default)
    {
        if (snapshotIds.Count == 0) return Empty;

        var nodes = await db.SbomComponents.AsNoTracking()
            .Where(c => snapshotIds.Contains(c.SbomSnapshotId))
            .Select(c => new DependencyNode(
                c.Id, c.SbomSnapshotId, c.Purl, c.Name, c.Version, c.DevDependency, c.Direct,
                c.CurrentReleasedAt, c.LatestReleasedAt))
            .ToListAsync(ct);
        var edges = await db.SbomDependencies.AsNoTracking()
            .Where(d => snapshotIds.Contains(d.SbomSnapshotId))
            .Select(d => new DependencyEdge(d.ParentComponentId, d.ChildComponentId))
            .ToListAsync(ct);
        return Compute(nodes, edges);
    }

    /// <summary>The pure part, separately testable: place every node given the edges.</summary>
    public static DependencyRoles Compute(IReadOnlyCollection<DependencyNode> nodes, IReadOnlyCollection<DependencyEdge> edges)
    {
        var byId = nodes.ToDictionary(n => n.Id);
        var roles = new Dictionary<Guid, DependencyRole>(nodes.Count);
        var sources = new Dictionary<Guid, string>();

        // Edges are per snapshot already (both ends belong to one); an edge to a node outside the
        // set, or a self-loop, says nothing about direct-ness and is skipped.
        var children = new Dictionary<Guid, List<Guid>>();
        var hasParent = new HashSet<Guid>();
        foreach (var e in edges)
        {
            if (e.Parent == e.Child || !byId.ContainsKey(e.Parent) || !byId.ContainsKey(e.Child)) continue;
            if (!children.TryGetValue(e.Parent, out var list)) children[e.Parent] = list = [];
            list.Add(e.Child);
            hasParent.Add(e.Child);
        }

        foreach (var snapshot in nodes.GroupBy(n => n.SnapshotId))
        {
            var members = snapshot.ToArray();
            string source;
            Func<DependencyNode, bool?> direct;
            if (members.Any(n => n.RecordedDirect is not null))
            {
                source = SourceSbomRoot;
                direct = n => n.RecordedDirect ?? false;
            }
            else if (members.Any(n => hasParent.Contains(n.Id) || children.ContainsKey(n.Id)))
            {
                source = SourceNoIncomingEdge;
                direct = n => !hasParent.Contains(n.Id);
            }
            else
            {
                source = SourceNone;
                direct = _ => null;
            }
            sources[snapshot.Key] = source;

            // Walk down from each direct dependency once; everything it reaches is pulled in by it.
            var pulledInBy = members.ToDictionary(n => n.Id, _ => new List<DependencyNode>());
            foreach (var root in members.Where(n => direct(n) == true))
            {
                var seen = new HashSet<Guid> { root.Id };
                var stack = new Stack<Guid>();
                stack.Push(root.Id);
                while (stack.Count > 0)
                {
                    if (!children.TryGetValue(stack.Pop(), out var kids)) continue;
                    foreach (var kid in kids)
                    {
                        if (!seen.Add(kid)) continue;
                        if (pulledInBy.TryGetValue(kid, out var into)) into.Add(root);
                        stack.Push(kid);
                    }
                }
            }

            foreach (var n in members)
            {
                roles[n.Id] = new DependencyRole(
                    n.Id, n.SnapshotId, n.Purl, n.Name, n.Version, n.DevDependency, direct(n),
                    pulledInBy[n.Id]
                        .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(p => p.Purl, StringComparer.Ordinal)
                        .Select(p => new DependencyRef(p.Id, p.Name, p.Version, p.Purl))
                        .ToArray(),
                    n.CurrentReleasedAt, n.LatestReleasedAt);
            }
        }

        return new DependencyRoles(roles, sources);
    }
}

/// <summary>A component as <see cref="DependencyRoles"/> reads it. <c>RecordedDirect</c> is the
/// SBOM root's word — null when the producer recorded no root.</summary>
public sealed record DependencyNode(
    Guid Id, Guid SnapshotId, string Purl, string Name, string Version, bool DevDependency, bool? RecordedDirect,
    DateTimeOffset? CurrentReleasedAt = null, DateTimeOffset? LatestReleasedAt = null);

public sealed record DependencyEdge(Guid Parent, Guid Child);

/// <summary>A direct dependency, named for the answer.</summary>
public sealed record DependencyRef(Guid ComponentId, string Name, string Version, string Purl);

/// <summary>
/// One component, placed. <c>Direct</c> is null when the SBOM cannot say (no edges, no root).
/// <c>PulledInBy</c> is every direct dependency whose closure contains it — empty for a direct
/// dependency nothing else pulls in. <c>DevDependency</c> is the producer's word, stored as sent.
/// </summary>
public sealed record DependencyRole(
    Guid ComponentId, Guid SnapshotId, string Purl, string Name, string Version, bool DevDependency, bool? Direct,
    IReadOnlyList<DependencyRef> PulledInBy, DateTimeOffset? CurrentReleasedAt, DateTimeOffset? LatestReleasedAt);
