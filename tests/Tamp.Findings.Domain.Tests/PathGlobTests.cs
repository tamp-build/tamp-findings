using Tamp.Findings.Domain.Suppressions;

namespace Tamp.Findings.Domain.Tests;

/// <summary>
/// The path half of a suppression-set entry (TFND-314). Every rule written up in
/// docs/SUPPRESSION-SETS.md has a case here; if the doc and this file disagree, this file is right
/// and the doc is the bug.
/// </summary>
public class PathGlobTests
{
    private static PathGlob G(string pattern)
    {
        Assert.True(PathGlob.TryParse(pattern, out var glob, out var error), error);
        return glob!;
    }

    // ---- * and ? stay inside one segment -------------------------------------------------------

    [Theory]
    [InlineData("src/*.ts", "src/a.ts", true)]
    [InlineData("src/*.ts", "src/.ts", true)]             // * may match nothing
    [InlineData("src/*.ts", "src/sub/a.ts", false)]       // * never crosses a /
    [InlineData("src/*.ts", "lib/src/a.ts", false)]       // anchored at the repo root
    [InlineData("src/?.ts", "src/a.ts", true)]
    [InlineData("src/?.ts", "src/ab.ts", false)]
    [InlineData("src/a?b.ts", "src/a/b.ts", false)]       // ? never matches a /
    [InlineData("src/*/x.ts", "src/a/x.ts", true)]
    [InlineData("src/*/x.ts", "src/a/b/x.ts", false)]
    public void Single_segment_wildcards(string pattern, string path, bool expected) =>
        Assert.Equal(expected, G(pattern).IsMatch(path));

    // ---- ** is whole segments, zero or more ----------------------------------------------------

    [Theory]
    [InlineData("**/celebration.ts", "celebration.ts", true)]                 // zero directories
    [InlineData("**/celebration.ts", "renderer/src/celebration.ts", true)]
    [InlineData("**/celebration.ts", "renderer/src/my-celebration.ts", false)]
    [InlineData("**/celebration.ts", "renderer/src/celebration.tsx", false)]
    [InlineData("src/**/x.ts", "src/x.ts", true)]
    [InlineData("src/**/x.ts", "src/a/b/c/x.ts", true)]
    [InlineData("src/**/x.ts", "lib/src/x.ts", false)]
    [InlineData("src/**", "src/a.ts", true)]
    [InlineData("src/**", "src/a/b.ts", true)]
    [InlineData("src/**", "src", false)]                                      // the directory is not a file in it
    [InlineData("src/**", "srcx/a.ts", false)]
    [InlineData("**/legacy/**/*.cs", "a/legacy/b/c.cs", true)]
    [InlineData("**/legacy/**/*.cs", "legacy/c.cs", true)]
    [InlineData("**/legacy/**/*.cs", "a/notlegacy/c.cs", false)]
    public void Double_star_spans_whole_segments(string pattern, string path, bool expected) =>
        Assert.Equal(expected, G(pattern).IsMatch(path));

    // ---- {a,b} alternation ---------------------------------------------------------------------

    [Theory]
    [InlineData("cardfx/src/{sounds,ticks}.ts", "cardfx/src/sounds.ts", true)]
    [InlineData("cardfx/src/{sounds,ticks}.ts", "cardfx/src/ticks.ts", true)]
    [InlineData("cardfx/src/{sounds,ticks}.ts", "cardfx/src/celebration.ts", false)]
    [InlineData("{src,lib}/x.ts", "lib/x.ts", true)]
    [InlineData("{src/a,lib}/x.ts", "src/a/x.ts", true)]                       // an alternative may hold a /
    [InlineData("src/x.{ts,{js,mjs}}", "src/x.mjs", true)]                     // nested
    [InlineData("src/x{,.min}.js", "src/x.js", true)]                          // an empty alternative
    [InlineData("src/x{,.min}.js", "src/x.min.js", true)]
    [InlineData("src/a,b.ts", "src/a,b.ts", true)]                             // a comma outside braces is literal
    public void Braces_are_alternatives(string pattern, string path, bool expected) =>
        Assert.Equal(expected, G(pattern).IsMatch(path));

    // ---- literal, case-sensitive ---------------------------------------------------------------

    [Theory]
    [InlineData("app/[id].tsx", "app/[id].tsx", true)]       // brackets are literal (Next.js route files)
    [InlineData("app/[id].tsx", "app/i.tsx", false)]
    [InlineData("src/a+b (1).ts", "src/a+b (1).ts", true)]   // regex metacharacters are literal
    [InlineData("src/a.ts", "src/aXts", false)]              // . is literal
    [InlineData("src/Foo.cs", "src/foo.cs", false)]          // case-sensitive
    [InlineData("SRC/**/x.cs", "src/a/x.cs", false)]
    public void Everything_else_is_literal_and_case_sensitive(string pattern, string path, bool expected) =>
        Assert.Equal(expected, G(pattern).IsMatch(path));

    // ---- finding paths as scanners send them ---------------------------------------------------

    [Theory]
    [InlineData("renderer/src/celebration.ts", true)]
    [InlineData("./renderer/src/celebration.ts", true)]                                  // leading ./
    [InlineData("renderer\\src\\celebration.ts", true)]                                  // backslashes
    [InlineData("file:///home/runner/work/app/app/renderer/src/celebration.ts", true)]   // absolute URI: suffix
    [InlineData("/workspace/acme/app/renderer/src/celebration.ts", true)]                // absolute path: suffix
    [InlineData("C:\\agent\\_work\\1\\s\\renderer\\src\\celebration.ts", true)]
    [InlineData("vendor/renderer/src/celebration.ts", false)]                            // relative: anchored
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Finding_paths_are_normalised(string? path, bool expected) =>
        Assert.Equal(expected, G("renderer/src/celebration.ts").MatchesFindingPath(path));

    [Fact]
    public void An_absolute_path_matches_on_whole_segments_only()
    {
        var g = G("src/x.ts");
        Assert.True(g.MatchesFindingPath("/home/runner/work/r/r/src/x.ts"));
        Assert.False(g.MatchesFindingPath("/home/runner/work/r/r/mysrc/x.ts"));
    }

    // ---- what is refused, and why --------------------------------------------------------------

    [Theory]
    [InlineData("**")]
    [InlineData("*")]
    [InlineData("**/*")]
    [InlineData("**/*.ts")]
    [InlineData("*/*.{ts,js}")]
    [InlineData("**/?.ts")]
    [InlineData("*.*")]
    public void A_glob_that_names_nothing_is_a_rule_everywhere_entry_and_is_refused(string pattern)
    {
        var error = PathGlob.Validate(pattern);
        Assert.NotNull(error);
        Assert.Contains("rule-everywhere", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("**/celebration.ts")]
    [InlineData("src/**")]
    [InlineData("src/legacy/**/*.ts")]
    [InlineData("**/*.test.ts")]
    [InlineData("**/{a,b}.ts")]
    [InlineData("**/.eslintrc")]
    [InlineData("**/Dockerfile")]
    [InlineData("Makefile")]
    public void A_glob_that_names_a_directory_or_a_file_is_accepted(string pattern) =>
        Assert.Null(PathGlob.Validate(pattern));

    [Theory]
    [InlineData(null, "needs a path glob")]
    [InlineData("  ", "needs a path glob")]
    [InlineData(" src/x.ts", "whitespace")]
    [InlineData("src\\x.ts", "separator")]
    [InlineData("/src/x.ts", "repo-relative")]
    [InlineData("src/", "must not end with /")]
    [InlineData("src//x.ts", "empty segment")]
    [InlineData("src/../x.ts", ". or ..")]
    [InlineData("./src/x.ts", ". or ..")]
    [InlineData("src/a**/x.ts", "whole path segment")]
    [InlineData("src/***/x.ts", "whole path segment")]
    [InlineData("{src,**}/x.ts", "inside {")]
    [InlineData("src/{a,b.ts", "never closed")]
    [InlineData("src/a,b}.ts", "no matching")]
    [InlineData("src/\tx.ts", "control")]
    public void Malformed_globs_are_refused_with_a_reason(string? pattern, string because)
    {
        var error = PathGlob.Validate(pattern);
        Assert.NotNull(error);
        Assert.Contains(because, error, StringComparison.Ordinal);
    }

    [Fact]
    public void A_glob_over_the_length_limit_is_refused() =>
        Assert.Contains("longer than", PathGlob.Validate("src/" + new string('a', PathGlob.MaxLength)), StringComparison.Ordinal);

    [Fact]
    public void Get_caches_and_returns_null_for_a_stored_glob_that_no_longer_validates()
    {
        Assert.Same(PathGlob.Get("**/cache-me.ts"), PathGlob.Get("**/cache-me.ts"));
        Assert.Null(PathGlob.Get("**/*"));
        Assert.Equal("**/cache-me.ts", PathGlob.Get("**/cache-me.ts")!.ToString());
    }

    [Fact]
    public void A_pathological_pattern_does_not_backtrack()
    {
        // NonBacktracking: a pattern of many stars against a long near-miss stays linear.
        var g = G("src/" + string.Concat(Enumerable.Repeat("*a", 20)) + "x.ts");
        var path = "src/" + new string('a', 5000) + ".ts";
        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.False(g.IsMatch(path));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2));
    }
}
