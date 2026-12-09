namespace Tamp.Findings.Application.Risk;

public enum CoverageTreeNodeKind { Namespace, File, Assembly }

/// <summary>
/// One row of the coverage tree. Counts are SUMS of the classes beneath — a parent's
/// percentage is recomputed from them, never averaged from its children's percentages,
/// so a 3-line namespace at 0% cannot drag a 3,000-line one down to 50% (TFND-279).
/// </summary>
public sealed record CoverageTreeNode(
    string Id,
    string Label,
    CoverageTreeNodeKind Kind,
    int CoveredSeq, int TotalSeq, int CoveredBranch, int TotalBranch,
    IReadOnlyList<string> Assemblies,
    bool ShowAssemblies,
    IReadOnlyList<CoverageTreeNode> Children,
    string? Path = null)
{
    /// <summary>Null when there is nothing executable: "0%" would claim untested code exists.</summary>
    public double? SeqPercent => TotalSeq == 0 ? null : 100.0 * CoveredSeq / TotalSeq;
    public double? BranchPercent => TotalBranch == 0 ? null : 100.0 * CoveredBranch / TotalBranch;
    public bool Expandable => Children.Count > 0;
}

public readonly record struct CoverageTreeRow(CoverageTreeNode Node, int Depth);

/// <summary>
/// The coverage page's namespace tree (TFND-279). The flat per-assembly table rendered every
/// assembly, namespace and file at once — ~387 rows on this repo, no overview. Namespaces are
/// treated as a real hierarchy by dotted segment so "one level deeper" means something, with
/// single-child chains collapsed (<c>Tamp</c> → <c>Findings</c> → <c>Web</c> reads as
/// <c>Tamp.Findings.Web</c>) and a lone common root hoisted away so the first level is not one
/// lonely node. Assemblies are not a level: in .NET the top namespace is usually the assembly
/// name, so the assembly rides as a tag on the row where the set of contributing assemblies
/// changes. Pure functions over <see cref="CoverageModuleRow"/> so the page needs no new query.
/// </summary>
public static class CoverageTree
{
    public const string GlobalNamespace = "(global)";

    public static IReadOnlyList<CoverageTreeNode> Build(IReadOnlyList<CoverageModuleRow>? modules)
    {
        if (modules is null || modules.Count == 0) return [];
        var root = new Builder("", "");
        var legacy = new List<CoverageTreeNode>();
        foreach (var m in modules)
        {
            // Reports ingested before per-class persistence have module totals only: keep them
            // visible as childless assembly rows so the top level still sums to the report.
            if (m.Namespaces.Count == 0)
            {
                legacy.Add(new CoverageTreeNode("asm:" + m.Name, m.Name, CoverageTreeNodeKind.Assembly,
                    m.CoveredSeq, m.TotalSeq, m.CoveredBranch, m.TotalBranch, [m.Name], true, []));
                continue;
            }
            foreach (var ns in m.Namespaces)
            {
                var node = ns.Name == GlobalNamespace
                    ? root.Child(GlobalNamespace, GlobalNamespace)
                    : ns.Name.Split('.').Aggregate(root, (b, seg) => b.Child(seg, b.Id.Length == 0 ? seg : b.Id + "." + seg));
                foreach (var f in ns.Files)
                    node.AddFile(m.Name, f);
            }
        }

        var top = root.Children.Values.Select(c => c.Freeze("", null)).ToList();
        top = Hoist(top);
        top.AddRange(legacy);
        return Sort(top.Select(t => t with { ShowAssemblies = true }));
    }

    // While one real namespace holds everything, its children become the first level — the
    // reader opened the page to compare Api against Web, not to click "Tamp.Findings" first.
    // A root with types of its own keeps them as a same-named row of just those files.
    // "(global)" (top-level Program classes) does not count as a competing root.
    private static List<CoverageTreeNode> Hoist(List<CoverageTreeNode> top)
    {
        while (true)
        {
            var real = top.Where(n => n.Kind == CoverageTreeNodeKind.Namespace && n.Id != GlobalNamespace).ToList();
            if (real.Count != 1) return top;
            var lone = real[0];
            var subNamespaces = lone.Children.Where(c => c.Kind == CoverageTreeNodeKind.Namespace).ToList();
            if (subNamespaces.Count == 0) return top;

            var next = top.Where(n => !ReferenceEquals(n, lone)).ToList();
            next.AddRange(subNamespaces.Select(c => c with { Label = c.Id }));
            var ownFiles = lone.Children.Where(c => c.Kind == CoverageTreeNodeKind.File).ToList();
            if (ownFiles.Count > 0)
                next.Add(Rollup(lone.Id, lone.Id, ownFiles, null));
            top = next;
        }
    }

    private static CoverageTreeNode Rollup(string id, string label, IReadOnlyList<CoverageTreeNode> children, IReadOnlyList<string>? parentAssemblies)
    {
        var asm = children.SelectMany(c => c.Assemblies).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        return new CoverageTreeNode(id, label, CoverageTreeNodeKind.Namespace,
            children.Sum(c => c.CoveredSeq), children.Sum(c => c.TotalSeq),
            children.Sum(c => c.CoveredBranch), children.Sum(c => c.TotalBranch),
            asm, parentAssemblies is null || !parentAssemblies.SequenceEqual(asm), Sort(children));
    }

    // Lowest coverage first at every level (the reader is hunting for what is untested), bigger
    // first among equals; rows with nothing executable carry no signal and go last.
    private static List<CoverageTreeNode> Sort(IEnumerable<CoverageTreeNode> nodes) => nodes
        .OrderBy(n => n.SeqPercent is null)
        .ThenBy(n => n.SeqPercent ?? 0)
        .ThenByDescending(n => n.TotalSeq)
        .ThenBy(n => n.Label, StringComparer.Ordinal)
        .ToList();

    private sealed class Builder(string segment, string id)
    {
        public string Segment { get; } = segment;
        public string Id { get; } = id;
        public SortedDictionary<string, Builder> Children { get; } = new(StringComparer.Ordinal);
        // Keyed by path: one file can hold classes of one namespace from several assemblies
        // (linked sources) — those sum, like the report totals do.
        private readonly Dictionary<string, FileSums> _files = new(StringComparer.Ordinal);

        public Builder Child(string seg, string childId)
        {
            if (!Children.TryGetValue(seg, out var b)) Children[seg] = b = new Builder(seg, childId);
            return b;
        }

        public void AddFile(string assembly, CoverageFileRow f)
        {
            if (!_files.TryGetValue(f.Path, out var sums)) _files[f.Path] = sums = new FileSums();
            sums.Assemblies.Add(assembly);
            sums.CoveredSeq += f.CoveredSeq; sums.TotalSeq += f.TotalSeq;
            sums.CoveredBranch += f.CoveredBranch; sums.TotalBranch += f.TotalBranch;
        }

        public CoverageTreeNode Freeze(string labelPrefix, IReadOnlyList<string>? parentAssemblies)
        {
            // Single-child chain with no types of its own: fold into the child's label.
            if (_files.Count == 0 && Children.Count == 1)
                return Children.Values.First().Freeze(labelPrefix + Segment + ".", parentAssemblies);

            var files = _files.Select(kv => new CoverageTreeNode(
                $"{Id}|{kv.Key}", FileName(kv.Key), CoverageTreeNodeKind.File,
                kv.Value.CoveredSeq, kv.Value.TotalSeq, kv.Value.CoveredBranch, kv.Value.TotalBranch,
                kv.Value.Assemblies.ToList(), false, [], kv.Key)).ToList();
            var asm = files.SelectMany(f => f.Assemblies)
                .Concat(Children.Values.SelectMany(c => c.AllAssemblies()))
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            var kids = Children.Values.Select(c => c.Freeze("", asm)).Concat(files).ToList();
            return Rollup(Id, labelPrefix + Segment, kids, parentAssemblies);
        }

        private IEnumerable<string> AllAssemblies() =>
            _files.Values.SelectMany(v => v.Assemblies).Concat(Children.Values.SelectMany(c => c.AllAssemblies()));

        private static string FileName(string path)
        {
            var i = path.LastIndexOfAny(['/', '\\']);
            return i >= 0 ? path[(i + 1)..] : path;
        }
    }

    private sealed class FileSums
    {
        public int CoveredSeq, TotalSeq, CoveredBranch, TotalBranch;
        public SortedSet<string> Assemblies { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// The rows to render: top level always, children only under open nodes — so 300+ hidden
    /// rows are never in the DOM. Ids in <paramref name="open"/> that are not reachable are ignored.
    /// </summary>
    public static IReadOnlyList<CoverageTreeRow> Visible(IReadOnlyList<CoverageTreeNode> roots, IReadOnlySet<string> open)
    {
        var rows = new List<CoverageTreeRow>();
        void Walk(IReadOnlyList<CoverageTreeNode> nodes, int depth)
        {
            foreach (var n in nodes)
            {
                rows.Add(new CoverageTreeRow(n, depth));
                if (n.Expandable && open.Contains(n.Id)) Walk(n.Children, depth + 1);
            }
        }
        Walk(roots, 0);
        return rows;
    }

    /// <summary>Opens or closes one node. Closing also forgets everything open beneath it, so
    /// re-opening shows one level, and the URL never carries state the reader cannot see.</summary>
    public static IReadOnlySet<string> Toggle(IReadOnlyList<CoverageTreeNode> roots, IReadOnlySet<string> open, string id)
    {
        var next = new HashSet<string>(open, StringComparer.Ordinal);
        if (next.Contains(id))
        {
            next.Remove(id);
            if (Find(roots, id) is { } node)
                foreach (var d in Descendants(node)) next.Remove(d.Id);
        }
        else if (Find(roots, id) is { Expandable: true })
            next.Add(id);
        return next;
    }

    /// <summary>Every visible, collapsed, expandable node opens — the whole frontier one level deeper.</summary>
    public static IReadOnlySet<string> ExpandOneLevel(IReadOnlyList<CoverageTreeNode> roots, IReadOnlySet<string> open)
    {
        var next = Reachable(roots, open);
        foreach (var r in Visible(roots, open))
            if (r.Node.Expandable) next.Add(r.Node.Id);
        return next;
    }

    /// <summary>The way back up: close every open node at the deepest open depth, so a run of
    /// "expand one level" unwinds one press at a time. (Closing each branch's own deepest node
    /// instead would fold a shallow branch shut while a deep one was still being walked back.)</summary>
    public static IReadOnlySet<string> CollapseOneLevel(IReadOnlyList<CoverageTreeNode> roots, IReadOnlySet<string> open)
    {
        var next = Reachable(roots, open);
        var openRows = Visible(roots, next).Where(r => next.Contains(r.Node.Id)).ToList();
        if (openRows.Count == 0) return next;
        var depth = openRows.Max(r => r.Depth);
        foreach (var r in openRows.Where(r => r.Depth == depth)) next.Remove(r.Node.Id);
        return next;
    }

    /// <summary>Whether any visible node could still open (drives the button's disabled state).</summary>
    public static bool CanExpand(IReadOnlyList<CoverageTreeNode> roots, IReadOnlySet<string> open) =>
        Visible(roots, open).Any(r => r.Node.Expandable && !open.Contains(r.Node.Id));

    // Open ids that are actually showing — stale ones (a namespace gone in this build, a child
    // of a closed parent) are dropped rather than carried forward into the URL.
    private static HashSet<string> Reachable(IReadOnlyList<CoverageTreeNode> roots, IReadOnlySet<string> open) =>
        Visible(roots, open).Where(r => open.Contains(r.Node.Id)).Select(r => r.Node.Id).ToHashSet(StringComparer.Ordinal);

    private static CoverageTreeNode? Find(IReadOnlyList<CoverageTreeNode> nodes, string id)
    {
        foreach (var n in nodes)
        {
            if (n.Id == id) return n;
            if (Find(n.Children, id) is { } hit) return hit;
        }
        return null;
    }

    private static IEnumerable<CoverageTreeNode> Descendants(CoverageTreeNode n) =>
        n.Children.SelectMany(c => Descendants(c).Prepend(c));

    // ── URL form: ?open=Tamp.Findings.Web,Tamp.Findings.Web.Components ──────────────────
    // Comma-joined (a namespace cannot contain one), sorted so the same view is the same link.

    public static string FormatOpen(IEnumerable<string> open) =>
        string.Join(',', open.Order(StringComparer.Ordinal).Select(Uri.EscapeDataString));

    public static IReadOnlySet<string> ParseOpen(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? new HashSet<string>(StringComparer.Ordinal)
            : Uri.UnescapeDataString(value)
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToHashSet(StringComparer.Ordinal);
}
