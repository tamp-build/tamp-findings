using Tamp.Findings.Application.Risk;

namespace Tamp.Findings.Application.Tests;

// The Tests page's pure logic (TFND-274): how a stored case name splits, which skips "can't explain
// themselves", how failures and skips group, and where a run stops being complete. Shapes taken
// from the lab's be159b0 run on tamp-findings.
public class TestRunDetailTests
{
    private const string Cls = "Tamp.Findings.Integration.Tests.ProjectSettingsIntegrationTests";
    private const string Generic = "Exception of type 'Xunit.SkipException' was thrown.";

    // ── Name parsing ───────────────────────────────────────────────────────

    [Fact]
    public void A_trx_case_name_splits_into_method_and_arguments()
    {
        var n = TestNames.Parse("Anything_that_is_not_owner_slash_name_is_refused(repository: \"https://github.com/tamp-build/tamp-findings\")", Cls);

        Assert.Equal("Anything_that_is_not_owner_slash_name_is_refused", n.Method);
        Assert.Equal("(repository: \"https://github.com/tamp-build/tamp-findings\")", n.Arguments);
    }

    [Theory]
    // Arguments holding dots, parens, quotes and a nested call: the split is on the FIRST '('.
    [InlineData("M(payload: \"2026-12-31T00:00:00.0000000+00:00\", expectedUtc: \"2026-12-31T00:00:00Z\")", "M")]
    [InlineData("M(s: \"a.b(c)\")", "M")]
    [InlineData("M(text: \"Ns.Class.Method(x)\")", "M")]
    [InlineData("M(rule: \"10202\", title: \"Absence of anti-CSRF tokens\")", "M")]
    public void Theory_arguments_never_leak_into_the_method(string name, string method)
    {
        var n = TestNames.Parse(name, Cls);
        Assert.Equal(method, n.Method);
        Assert.Equal(name[1..], n.Arguments);
    }

    [Fact]
    public void A_fully_qualified_name_has_its_class_removed()
    {
        Assert.Equal(new TestCaseName("Works", null), TestNames.Parse(Cls + ".Works", Cls));
        Assert.Equal(new TestCaseName("Works", "(x: \"a.b\")"), TestNames.Parse(Cls + ".Works(x: \"a.b\")", Cls));
        // A producer whose class column disagrees with the qualified name: last segment before '('.
        Assert.Equal(new TestCaseName("Works", "(1)"), TestNames.Parse("Other.Ns.Thing.Works(1)", "Something.Else"));
    }

    [Fact]
    public void Plain_names_and_empty_argument_lists_have_no_arguments()
    {
        Assert.Equal(new TestCaseName("Works", null), TestNames.Parse("Works", Cls));
        Assert.Equal(new TestCaseName("Works", null), TestNames.Parse("Works()", Cls));
    }

    [Fact]
    public void A_prose_display_name_is_not_split_on_its_dots()
    {
        Assert.Equal("Adds two numbers. Then more.", TestNames.Parse("Adds two numbers. Then more.", Cls).Method);
    }

    [Fact]
    public void Generic_methods_and_classes_keep_their_type_arguments()
    {
        Assert.Equal("Roundtrip<System.String>", TestNames.Parse("Roundtrip<System.String>(value: \"x\")", "Ns.C").Method);
        Assert.Equal("Box<System.Int32>", TestNames.ShortClass("Ns.Box<System.Int32>"));
    }

    [Theory]
    [InlineData(Cls, "ProjectSettingsIntegrationTests")]
    [InlineData("Ns.Outer+Inner", "Outer+Inner")]
    [InlineData("NoNamespace", "NoNamespace")]
    [InlineData("", "")]
    public void The_class_drops_its_namespace(string full, string expected) =>
        Assert.Equal(expected, TestNames.ShortClass(full));

    // ── Common prefix ─────────────────────────────────────────────────────

    [Fact]
    public void The_shared_assembly_prefix_is_computed_on_a_dot_boundary()
    {
        Assert.Equal("Tamp.Findings.", TestNames.CommonPrefix(
            ["Tamp.Findings.Integration.Tests", "Tamp.Findings.Api.Tests", "Tamp.Findings.ApiBGate.Tests", "Tamp.Findings.Application.Tests"]));
        // "Api" and "ApiBGate" share "Tamp.Findings.Api" as characters, not as a segment.
        Assert.Equal("Tamp.Findings.", TestNames.CommonPrefix(["Tamp.Findings.Api.Tests", "Tamp.Findings.ApiBGate.Tests"]));
        Assert.Equal("Acme.", TestNames.CommonPrefix(["Acme.Api.Tests", "Acme.Core.Tests"]));
    }

    [Fact]
    public void No_prefix_when_there_is_nothing_to_share()
    {
        Assert.Equal("", TestNames.CommonPrefix(["Tamp.Findings.Api.Tests"]));           // one project
        Assert.Equal("", TestNames.CommonPrefix(["Alpha.Tests", "Beta.Tests"]));
        Assert.Equal("", TestNames.CommonPrefix([]));
        // Never the whole of a name: "Acme" would leave "Acme.Tests"'s sibling empty.
        Assert.Equal("", TestNames.CommonPrefix(["Acme.Tests", "Acme.Tests"]));
        Assert.Equal("Acme.", TestNames.CommonPrefix(["Acme.Tests", "Acme.Tests.Slow"]));
    }

    // ── Messages ──────────────────────────────────────────────────────────

    [Fact]
    public void Only_the_first_line_of_a_message_is_the_result()
    {
        Assert.Equal("Assert.Equal() Failure: Values differ", TestNames.FirstLine("\n  Assert.Equal() Failure: Values differ\r\nExpected: 1\nActual:   2"));
        Assert.Null(TestNames.FirstLine("  \n "));
        Assert.Null(TestNames.FirstLine(null));
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData(Generic, true)]
    [InlineData("Xunit.SkipException : " + Generic, true)]
    [InlineData("Exception of type 'System.Exception' was thrown.", true)]
    [InlineData("TAMP_FINDINGS_TEST_DB not set", false)]
    [InlineData("Exception of type 'Xunit.SkipException' was thrown. Needs Docker.", false)]
    public void A_skip_with_only_the_default_exception_text_has_no_reason(string? message, bool reasonless) =>
        Assert.Equal(reasonless, TestNames.IsReasonless(message));

    [Theory]
    [InlineData("Xunit.SkipException : " + Generic, true)]
    [InlineData("$XunitDynamicSkip$needs a database", true)]
    [InlineData("Assert.True() Failure", false)]
    [InlineData(null, false)]
    public void A_failure_carrying_a_skip_exception_is_recognised(string? message, bool expected) =>
        Assert.Equal(expected, TestNames.IsSkipException(message));

    // ── Failure grouping ──────────────────────────────────────────────────

    [Fact]
    public void Theory_cases_of_one_method_collapse_into_one_row_with_their_arguments()
    {
        const string asm = "Tamp.Findings.Integration.Tests";
        var msg = "Xunit.SkipException : " + Generic;
        var rows = TestProblemGrouping.GroupFailures(
        [
            new(asm, Cls, "Refused(repository: \"tamp-findings\")", msg),
            new(asm, Cls, "Refused(repository: \"tamp-build/\")", msg),
            new(asm, Cls, "Refused(repository: \"https://github.com/tamp-build/tamp-findings\")", msg),
            new(asm, Cls, "Refused(repository: \"tamp-build/tamp-findings.git/tree/main\")", msg),
            new(asm, "Ns.Other", "Plain", "Assert.True() Failure\nExpected: True"),
        ]);

        Assert.Equal(2, rows.Count);
        var theory = Assert.Single(rows, r => r.Method == "Refused");
        Assert.Equal(4, theory.Cases);
        Assert.Equal(4, theory.Arguments.Count);
        Assert.Equal("(repository: \"https://github.com/tamp-build/tamp-findings\")", theory.Arguments[0]);   // ordinal order
        Assert.True(theory.IsTheory);
        Assert.True(theory.SkipReportedAsFailure);
        Assert.Equal(msg, theory.Result);
        Assert.Equal(0, theory.OtherResults);

        var fact = Assert.Single(rows, r => r.Method == "Plain");
        Assert.Equal(1, fact.Cases);
        Assert.Empty(fact.Arguments);
        Assert.False(fact.IsTheory);
        Assert.False(fact.SkipReportedAsFailure);
        Assert.Equal("Assert.True() Failure", fact.Result);
    }

    [Fact]
    public void The_most_common_first_line_is_the_result_and_the_rest_are_counted()
    {
        var rows = TestProblemGrouping.GroupFailures(
        [
            new("A", "Ns.C", "M(1)", "boom\nstack"),
            new("A", "Ns.C", "M(2)", "boom"),
            new("A", "Ns.C", "M(3)", "bang"),
            new("A", "Ns.C", "M(4)", null),
        ]);
        var m = Assert.Single(rows);
        Assert.Equal("boom", m.Result);
        Assert.Equal(1, m.OtherResults);
        Assert.Equal(4, m.Cases);
    }

    [Fact]
    public void The_same_method_name_in_two_classes_is_two_rows()
    {
        var rows = TestProblemGrouping.GroupFailures([new("A", "Ns.C1", "M", "x"), new("A", "Ns.C2", "M", "x")]);
        Assert.Equal(2, rows.Count);
    }

    // ── Skip grouping ─────────────────────────────────────────────────────

    [Fact]
    public void Reasonless_skips_merge_into_one_group_and_groups_sort_biggest_first()
    {
        var groups = TestProblemGrouping.GroupSkips(
            [(Generic, 780), (null, 2), ("TAMP_FINDINGS_TEST_DB not set", 56), ("needs Docker\nsee README", 3)],
            [
                new(Generic, "Asm.B", "Ns.Zed", "Z1"),
                new(Generic, "Asm.A", "Ns.Alpha", "A2"),
                new(Generic, "Asm.A", "Ns.Alpha", "A1"),
                new(null, "Asm.A", "Ns.Beta", "B1"),
                new("TAMP_FINDINGS_TEST_DB not set", "Asm.A", "Ns.Db", "D1"),
            ],
            listCap: 200);

        Assert.Equal(3, groups.Count);
        var none = groups[0];
        Assert.True(none.Reasonless);
        Assert.Equal(TestProblemGrouping.NoReasonLabel, none.Label);
        Assert.Equal(782, none.Count);
        Assert.Equal(Generic, none.RawText);
        Assert.Equal(4, none.Listed);
        // Grouped by class in assembly/class order, names in order.
        Assert.Equal(["Ns.Alpha", "Ns.Beta", "Ns.Zed"], none.Classes.Select(c => c.ClassName));
        Assert.Equal(["A1", "A2"], none.Classes[0].Tests);

        Assert.Equal("TAMP_FINDINGS_TEST_DB not set", groups[1].Label);
        Assert.False(groups[1].Reasonless);
        Assert.Null(groups[1].RawText);
        Assert.Equal(56, groups[1].Count);

        Assert.Equal("needs Docker", groups[2].Label);   // first line only
        Assert.Equal(0, groups[2].Listed);
    }

    [Fact]
    public void A_merged_group_is_recapped_at_the_list_cap()
    {
        var listed = Enumerable.Range(0, 5).Select(i => new SkippedTestCase(Generic, "A", "Ns.C", $"T{i}"))
            .Concat(Enumerable.Range(0, 5).Select(i => new SkippedTestCase(null, "A", "Ns.D", $"U{i}")));
        var g = Assert.Single(TestProblemGrouping.GroupSkips([(Generic, 500), (null, 500)], listed, listCap: 6));
        Assert.Equal(1000, g.Count);
        Assert.Equal(6, g.Listed);
        Assert.Equal(6, g.Classes.Sum(c => c.Tests.Count));
    }

    // ── Run state ─────────────────────────────────────────────────────────

    [Theory]
    [InlineData(1877, 0, 0, TestRunState.Complete)]
    [InlineData(1866, 4, 838, TestRunState.Incomplete)]     // be159b0: skips outrank failures
    [InlineData(100, 0, 10, TestRunState.Incomplete)]       // exactly the threshold
    [InlineData(100, 0, 9, TestRunState.PassedWithSkips)]
    [InlineData(100, 3, 9, TestRunState.Failing)]
    [InlineData(100, 3, 0, TestRunState.Failing)]
    [InlineData(0, 0, 0, TestRunState.Empty)]
    public void A_run_is_classified_by_its_failures_and_its_skipped_share(int total, int failed, int skipped, TestRunState expected) =>
        Assert.Equal(expected, TestRunAssessment.Classify(total, failed, skipped));
}
