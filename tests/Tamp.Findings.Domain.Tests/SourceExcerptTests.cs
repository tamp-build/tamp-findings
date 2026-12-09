using Tamp.Findings.Domain.Code;
using Tamp.Findings.Domain.Hashing;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Tests;

// TFND-276: the flagged lines cut out of a file, and the identity that rests on them.
public class SourceExcerptTests
{
    private static string[] File(params string[] lines) => lines;

    [Fact]
    public void The_snippet_is_the_flagged_lines_whole()
    {
        var lines = File("a", "b", "  var x = Foo();", "  return x;", "e");

        Assert.Equal("  var x = Foo();", SourceExcerpt.Snippet(lines, 3, null));
        Assert.Equal("  var x = Foo();", SourceExcerpt.Snippet(lines, 3, 3));
        Assert.Equal("  var x = Foo();\n  return x;", SourceExcerpt.Snippet(lines, 3, 4));
    }

    [Fact]
    public void An_end_before_the_start_is_a_one_line_region()
    {
        var lines = File("a", "b", "c");
        Assert.Equal("b", SourceExcerpt.Snippet(lines, 2, 0));
    }

    [Fact]
    public void A_region_outside_the_file_or_on_blank_lines_has_no_snippet()
    {
        var lines = File("a", "", "c");
        Assert.Null(SourceExcerpt.Snippet(lines, 0, null));
        Assert.Null(SourceExcerpt.Snippet(lines, 4, null));
        Assert.Null(SourceExcerpt.Snippet(lines, 2, null));
    }

    [Fact]
    public void A_long_region_is_cut_at_the_cap_deterministically()
    {
        var lines = Enumerable.Range(1, 100).Select(i => $"line {i}").ToArray();
        var snippet = SourceExcerpt.Snippet(lines, 10, 90)!;

        Assert.Equal(SourceExcerpt.MaxSnippetLines, SourceExcerpt.SplitLines(snippet).Length);
        Assert.Equal(snippet, SourceExcerpt.Snippet(lines, 10, 95));   // edits past the cap don't re-key
    }

    [Fact]
    public void A_very_long_line_is_clipped()
    {
        var lines = File(new string('x', 5000));
        Assert.Equal(SourceExcerpt.MaxLineChars + 1, SourceExcerpt.Snippet(lines, 1, null)!.Length);
    }

    [Fact]
    public void Context_is_three_lines_either_side_clamped_to_the_file()
    {
        var lines = Enumerable.Range(1, 10).Select(i => $"L{i}").ToArray();

        var mid = SourceExcerpt.Context(lines, 5, 6)!;
        Assert.Equal(2, mid.FirstLine);
        Assert.Equal("L2\nL3\nL4\nL5\nL6\nL7\nL8\nL9", mid.Text);

        var top = SourceExcerpt.Context(lines, 1, null)!;
        Assert.Equal(1, top.FirstLine);
        Assert.Equal("L1\nL2\nL3\nL4", top.Text);

        var bottom = SourceExcerpt.Context(lines, 10, null)!;
        Assert.Equal(7, bottom.FirstLine);
        Assert.Equal("L7\nL8\nL9\nL10", bottom.Text);
    }

    [Fact]
    public void Crlf_files_split_the_same_as_lf_files()
    {
        Assert.Equal(SourceExcerpt.SplitLines("a\nb\nc"), SourceExcerpt.SplitLines("a\r\nb\r\nc"));
    }

    // The "Done when" of TFND-276, at the unit level: the hash survives a blank line added above the
    // finding once it is keyed on the lines rather than the line number. The integration test drives the
    // same thing through the build's reader and the ingest endpoint.
    [Fact]
    public void A_blank_line_added_above_a_finding_does_not_change_its_hash()
    {
        var before = File("using System;", "class A {", "  void M() { var x = 1; }", "}");
        var after = new[] { "" }.Concat(before).ToArray();

        var h1 = FindingHasher.Compute(ScannerKind.Roslyn, "IDE0059", "src/A.cs",
            SourceExcerpt.Snippet(before, 3, null), line: 3);
        var h2 = FindingHasher.Compute(ScannerKind.Roslyn, "IDE0059", "src/A.cs",
            SourceExcerpt.Snippet(after, 4, null), line: 4);

        Assert.Equal(h1, h2);
    }

    [Fact]
    public void Without_the_snippet_the_same_edit_rekeys_the_finding()
    {
        // The defect, pinned: this is what every Roslyn finding did before TFND-276.
        Assert.NotEqual(
            FindingHasher.Compute(ScannerKind.Roslyn, "IDE0059", "src/A.cs", null, line: 3),
            FindingHasher.Compute(ScannerKind.Roslyn, "IDE0059", "src/A.cs", null, line: 4));
    }
}

public class FindingOccurrenceTests
{
    private static string H(string snippet) => FindingHasher.Compute(ScannerKind.Roslyn, "RCS1173", "src/E.cs", snippet);

    [Fact]
    public void A_snippet_that_occurs_once_keeps_its_plain_hash()
    {
        var h = H("return deny;");
        Assert.Equal([h], FindingHasher.AssignOccurrences([(h, 12)]));
    }

    [Fact]
    public void Identical_lines_in_one_file_stay_separate_findings()
    {
        var h = H("if (deny is not null) return deny;");
        var hashes = FindingHasher.AssignOccurrences([(h, 143), (h, 79), (h, 132), (h, 90)]);

        Assert.Equal(4, hashes.Distinct().Count());
        Assert.Equal(h, hashes[1]);   // the first in LINE order keeps the plain hash, not the first in the batch
    }

    [Fact]
    public void Shifting_every_occurrence_keeps_every_identity()
    {
        var h = H("if (deny is not null) return deny;");
        var before = FindingHasher.AssignOccurrences([(h, 79), (h, 90), (h, 132)]);
        var after = FindingHasher.AssignOccurrences([(h, 80), (h, 91), (h, 133)]);   // a blank line at the top

        Assert.Equal(before, after);
    }

    [Fact]
    public void The_same_finding_reported_twice_on_one_line_still_folds()
    {
        // Overlapping OpenGrep rules report one finding twice; ingest has always folded those.
        var h = H("eval(input)");
        var hashes = FindingHasher.AssignOccurrences([(h, 7), (h, 7)]);
        Assert.Single(hashes.Distinct());
    }

    [Fact]
    public void Different_snippets_are_numbered_independently()
    {
        var a = H("a();");
        var b = H("b();");
        var hashes = FindingHasher.AssignOccurrences([(a, 1), (b, 2), (a, 3)]);

        Assert.Equal(a, hashes[0]);
        Assert.Equal(b, hashes[1]);
        Assert.NotEqual(a, hashes[2]);
    }
}

public class RepoPathTests
{
    [Theory]
    [InlineData("src/Foo.cs", "file:///home/runner/work/x/x/src/Foo.cs", true)]
    [InlineData("src/Foo.cs", "file:///C:/repos/x/src/Foo.cs", true)]
    [InlineData("src\\Foo.cs", "src/Foo.cs", true)]
    [InlineData("src/Foo.cs", "file:///C:/repos/x/src/BigFoo.cs", false)]
    [InlineData("src/Foo.cs", "src/Bar.cs", false)]
    [InlineData(null, "src/Foo.cs", false)]
    public void Paths_match_on_whole_trailing_segments(string? a, string b, bool expected)
    {
        Assert.Equal(expected, RepoPath.Matches(a, b));
        Assert.Equal(expected, RepoPath.Matches(b, a));
    }

    [Fact]
    public void The_longest_candidate_wins()
    {
        var best = RepoPath.BestMatch("file:///home/runner/work/x/x/src/Api/Program.cs",
            ["Program.cs", "src/Api/Program.cs", "src/Web/Program.cs"]);
        Assert.Equal("src/Api/Program.cs", best);
    }

    [Theory]
    [InlineData("src/Foo.cs", true)]
    [InlineData("/home/runner/src/Foo.cs", false)]
    [InlineData("C:\\repos\\Foo.cs", false)]
    [InlineData("file:///C:/repos/Foo.cs", false)]
    [InlineData("https://example.test/x", false)]
    public void Relative_means_no_scheme_drive_or_root(string path, bool expected)
    {
        Assert.Equal(expected, RepoPath.IsRelative(path));
    }
}
