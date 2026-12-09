using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.History;

/// <summary>One side of a possible re-identification: a finding that stopped, or started, on a commit.</summary>
/// <param name="Key">The caller's identity for it.</param>
public sealed record ReidCandidate(string Key, string? Path, int? Line, string? Snippet);

/// <summary>
/// "Fixed + new" that is really one finding under a new identity (TFND-284).
///
/// A finding's identity is a hash, and the hash changes when the thing it is computed from does:
/// a line move under the old line-keyed hash, the TFND-276 switch to snippet keys, a SARIF emitter
/// switching from runner-absolute URIs to repo-relative paths. Each reads as the old finding
/// disappearing and a new one appearing on the same commit — on tamp-findings' lab history,
/// ~1,500 "fixed" SAST rows, almost all of them this. History that calls those fixes is noise.
///
/// So on one commit, of one scanner and rule, a finding that stopped and one that started in the
/// SAME FILE are paired 1:1 — the closest first: identical flagged code, then the nearest line.
/// Only the unpaired surplus is a genuine fix (old side) or a genuinely new finding (new side).
/// The caller groups by commit, scanner and rule; this does the pairing within one group.
/// </summary>
public static class Reidentification
{
    public static IReadOnlyList<(ReidCandidate Gone, ReidCandidate Arrived)> Match(
        IReadOnlyList<ReidCandidate> gone, IReadOnlyList<ReidCandidate> arrived)
    {
        var pairs = new List<(int G, int A, bool SameCode, int Distance)>();
        for (var g = 0; g < gone.Count; g++)
            for (var a = 0; a < arrived.Count; a++)
            {
                if (!SameFile(gone[g].Path, arrived[a].Path)) continue;
                var sameCode = !string.IsNullOrWhiteSpace(gone[g].Snippet)
                    && string.Equals(Code(gone[g].Snippet), Code(arrived[a].Snippet), StringComparison.Ordinal);
                var distance = gone[g].Line is { } x && arrived[a].Line is { } y ? Math.Abs(x - y) : int.MaxValue / 2;
                pairs.Add((g, a, sameCode, distance));
            }

        var usedG = new HashSet<int>();
        var usedA = new HashSet<int>();
        var result = new List<(ReidCandidate, ReidCandidate)>();
        foreach (var p in pairs.OrderByDescending(p => p.SameCode).ThenBy(p => p.Distance).ThenBy(p => p.G).ThenBy(p => p.A))
        {
            if (usedG.Contains(p.G) || usedA.Contains(p.A)) continue;
            usedG.Add(p.G);
            usedA.Add(p.A);
            result.Add((gone[p.G], arrived[p.A]));
        }
        return result;
    }

    /// <summary>
    /// The same file, however the emitter spelled it: "file:///home/runner/work/x/x/src/A.cs" and
    /// "src/A.cs" are one file (RepoPath's whole-segment suffix match). No path on either side is
    /// never a match — "same rule, somewhere" is not enough to call two findings one.
    /// </summary>
    public static bool SameFile(string? a, string? b) => RepoPath.Matches(a, b);

    private static string Code(string? s) => string.Join(' ', (s ?? "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
}
