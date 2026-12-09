using Tamp.Findings.Domain.History;

namespace Tamp.Findings.Domain.Tests;

/// <summary>
/// TFND-284: "stopped + started on the same commit, same rule, same file" is one finding under a
/// new identity, not a fix — and only the unpaired surplus is a fix or a new finding.
/// </summary>
public class ReidentificationTests
{
    private static ReidCandidate C(string key, string? path, int? line, string? snippet = null) => new(key, path, line, snippet);

    [Fact]
    public void A_line_move_in_the_same_file_pairs()
    {
        var pairs = Reidentification.Match([C("old", "src/A.cs", 10)], [C("new", "src/A.cs", 14)]);
        var (g, a) = Assert.Single(pairs);
        Assert.Equal(("old", "new"), (g.Key, a.Key));
    }

    [Fact]
    public void A_runner_absolute_uri_and_a_repo_relative_path_are_one_file()
    {
        var pairs = Reidentification.Match(
            [C("old", "file:///home/runner/work/shop/shop/src/A.cs", 10)], [C("new", "src/A.cs", 10)]);
        Assert.Single(pairs);
    }

    [Fact]
    public void Another_file_or_no_file_never_pairs()
    {
        Assert.Empty(Reidentification.Match([C("old", "src/A.cs", 10)], [C("new", "src/BigA.cs", 10)]));
        Assert.Empty(Reidentification.Match([C("old", null, 10)], [C("new", null, 10)]));
    }

    [Fact]
    public void Surplus_is_left_unpaired_nearest_line_first()
    {
        var pairs = Reidentification.Match(
            [C("top", "src/A.cs", 10), C("bottom", "src/A.cs", 40)],
            [C("moved", "src/A.cs", 42)]);
        var (g, a) = Assert.Single(pairs);
        Assert.Equal(("bottom", "moved"), (g.Key, a.Key));   // "top" is the genuine fix
    }

    [Fact]
    public void Identical_flagged_code_beats_a_nearer_line()
    {
        var pairs = Reidentification.Match(
            [C("near", "src/A.cs", 10, "Foo();"), C("same", "src/A.cs", 80, "Bar(x,  y);")],
            [C("new", "src/A.cs", 11, "Bar(x, y);")]);
        Assert.Equal("same", Assert.Single(pairs).Gone.Key);
    }

    [Fact]
    public void Pairs_are_one_to_one()
    {
        var pairs = Reidentification.Match(
            [C("a", "src/A.cs", 10), C("b", "src/A.cs", 20)],
            [C("x", "src/A.cs", 11), C("y", "src/A.cs", 12), C("z", "src/A.cs", 21)]);
        Assert.Equal(2, pairs.Count);
        Assert.Equal(["a:x", "b:z"], pairs.Select(p => $"{p.Gone.Key}:{p.Arrived.Key}").Order(StringComparer.Ordinal));
    }
}
