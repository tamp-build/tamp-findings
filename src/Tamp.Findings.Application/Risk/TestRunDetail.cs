using System.Text.RegularExpressions;

namespace Tamp.Findings.Application.Risk;

/// <summary>
/// What the Tests page says about a run (TFND-274). The page answers "what is the state of
/// the suite on this build" — it is a results summary that points at the code, not a debugger.
/// </summary>
public enum TestRunState
{
    /// <summary>Everything ran and everything passed.</summary>
    Complete,
    /// <summary>Nothing failed and a few tests were skipped — under <see cref="TestRunAssessment.IncompleteSkipShare"/>.</summary>
    PassedWithSkips,
    /// <summary>At least one test failed, and the run was otherwise complete enough to mean it.</summary>
    Failing,
    /// <summary>So much of the suite was skipped that the run did not really test the build.</summary>
    Incomplete,
    /// <summary>A run that reported no tests at all.</summary>
    Empty,
}

public static class TestRunAssessment
{
    /// <summary>
    /// A run that skipped this share of its suite or more is INCOMPLETE, whatever else it says.
    /// be159b0 skipped 45% (a DB-less CI run) and still read as 1,024 green passes; a tenth of
    /// the suite not running is already more than a handful of [Skip]s on flaky tests, and
    /// small enough that a real gap is never hidden. Incomplete outranks Failing: four failures
    /// in a run that skipped half the suite say less than the half that never ran.
    /// </summary>
    public const double IncompleteSkipShare = 0.10;

    /// <summary>A test project that skipped this share or more "was skipped almost entirely".</summary>
    public const double MostlySkippedShare = 0.90;

    public static double SkipShare(int total, int skipped) => total <= 0 ? 0 : (double)skipped / total;

    public static TestRunState Classify(int total, int failed, int skipped)
    {
        if (total <= 0) return TestRunState.Empty;
        if (SkipShare(total, skipped) >= IncompleteSkipShare) return TestRunState.Incomplete;
        if (failed > 0) return TestRunState.Failing;
        return skipped > 0 ? TestRunState.PassedWithSkips : TestRunState.Complete;
    }
}

/// <summary>A stored case name split for display: method, and the theory arguments if any.</summary>
public sealed record TestCaseName(string Method, string? Arguments);

/// <summary>Name and message parsing for the Tests page. Pure — unit-tested without a database.</summary>
public static partial class TestNames
{
    /// <summary>
    /// Split a stored case name into method and arguments. The trx ingest stores "Method(args)",
    /// but a junit producer or a trx fallback can store "Ns.Class.Method(args)", and theory
    /// arguments can hold anything — dots, parens, quotes, URLs — so the split is on the FIRST
    /// '(' (no identifier contains one) and only the part before it is searched for the class.
    /// </summary>
    public static TestCaseName Parse(string name, string? className)
    {
        var s = (name ?? "").Trim();
        var open = s.IndexOf('(');
        var head = open >= 0 ? s[..open] : s;
        var args = open >= 0 ? s[open..] : null;
        if (args is "()") args = null;

        if (!string.IsNullOrEmpty(className) && head.StartsWith(className + ".", StringComparison.Ordinal))
            head = head[(className.Length + 1)..];
        // A display name with spaces is prose ("Adds two numbers. Again."), not a qualified name.
        else if (!head.Contains(' '))
        {
            var dot = LastTopLevelDot(head);
            if (dot >= 0 && dot < head.Length - 1) head = head[(dot + 1)..];
        }
        return new TestCaseName(head.Length == 0 ? s : head, args);
    }

    /// <summary>"Tamp.Findings.Api.Tests.HubTests" → "HubTests" (nested "Outer+Inner" kept whole).</summary>
    public static string ShortClass(string className)
    {
        if (string.IsNullOrEmpty(className)) return "";
        var dot = LastTopLevelDot(className);
        return dot >= 0 && dot < className.Length - 1 ? className[(dot + 1)..] : className;
    }

    // The last '.' outside generic brackets, so "Foo<System.String>" stays one segment.
    private static int LastTopLevelDot(string s)
    {
        var depth = 0;
        for (var i = s.Length - 1; i >= 0; i--)
        {
            switch (s[i])
            {
                case '>' or ']': depth++; break;
                case '<' or '[': depth--; break;
                case '.' when depth == 0: return i;
            }
        }
        return -1;
    }

    /// <summary>
    /// The dotted prefix every name shares ("Tamp.Findings."), for de-emphasis — computed, never
    /// hardcoded, since every project names its test assemblies differently. Empty when there is
    /// fewer than two names or nothing in common, and never the whole of any name.
    /// </summary>
    public static string CommonPrefix(IEnumerable<string> names)
    {
        var list = names.Where(n => !string.IsNullOrEmpty(n)).Distinct(StringComparer.Ordinal).ToList();
        if (list.Count < 2) return "";
        var len = list.Min(n => n.Length);
        var i = 0;
        while (i < len && list.All(n => n[i] == list[0][i])) i++;
        var cut = list[0].LastIndexOf('.', Math.Max(0, i - 1));
        if (cut < 0 || i == 0) return "";
        var prefix = list[0][..(cut + 1)];
        return list.All(n => n.Length > prefix.Length) ? prefix : "";
    }

    /// <summary>The first non-blank line of a message — the assertion, not the diff under it.</summary>
    public static string? FirstLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        foreach (var line in text.Split('\n'))
        {
            var t = line.Trim();
            if (t.Length > 0) return t;
        }
        return null;
    }

    /// <summary>
    /// A skip that says nothing about why: no text, or only .NET's default exception message
    /// ("Exception of type 'Xunit.SkipException' was thrown."). On the lab, 782 of 838 skips
    /// on be159b0 were that string — it names the mechanism, not the reason.
    /// </summary>
    public static bool IsReasonless(string? skipMessage) =>
        string.IsNullOrWhiteSpace(skipMessage) || DefaultExceptionMessage().IsMatch(skipMessage.Trim());

    /// <summary>
    /// A FAILURE whose message is a skip exception: a [Fact]/[Theory] that called Skip.If without
    /// being [SkippableFact]/[SkippableTheory], so xunit reports the skip as a failure. That is what
    /// be159b0's four "failures" were.
    /// </summary>
    public static bool IsSkipException(string? failureMessage) =>
        failureMessage is not null
        && (failureMessage.Contains("SkipException", StringComparison.Ordinal)
            || failureMessage.StartsWith("$XunitDynamicSkip$", StringComparison.Ordinal));

    [GeneratedRegex(@"^(?:[\w.`+]+\s*:\s*)?Exception of type '[\w.`+]+' was thrown\.?$", RegexOptions.CultureInvariant, 1000)]
    private static partial Regex DefaultExceptionMessage();
}

/// <summary>One failed case as read from the store (message already truncated server-side).</summary>
public sealed record FailedTestCase(string Assembly, string ClassName, string Name, string? Message);

/// <summary>One skipped case listed under its reason.</summary>
public sealed record SkippedTestCase(string? Reason, string Assembly, string ClassName, string Name);

/// <summary>
/// One failing METHOD: theory cases of the same method collapse into one row with a count and
/// their arguments, so four cases of one theory are one line on the page, not four screens.
/// </summary>
/// <param name="Result">The most common first line among the cases' messages.</param>
/// <param name="OtherResults">How many other distinct first lines the cases carried.</param>
/// <param name="SkipReportedAsFailure">The message is a skip exception — see <see cref="TestNames.IsSkipException"/>.</param>
/// <param name="IsTheory">Any case carried arguments: decides [SkippableTheory] vs [SkippableFact] in the hint.</param>
public sealed record FailedTestMethod(
    string Assembly, string ClassName, string Method, int Cases, IReadOnlyList<string> Arguments,
    string? Result, int OtherResults, bool SkipReportedAsFailure, bool IsTheory);

/// <summary>Skipped tests of one class, under one reason.</summary>
public sealed record SkippedTestClass(string Assembly, string ClassName, IReadOnlyList<string> Tests);

/// <summary>
/// All skips sharing a reason. <paramref name="Reasonless"/> groups merge every empty or generic
/// message; <paramref name="RawText"/> keeps the text actually stored, shown dim.
/// </summary>
/// <param name="Listed">How many of <paramref name="Count"/> are listed in <paramref name="Classes"/> (capped).</param>
public sealed record SkipReasonGroup(
    string Label, bool Reasonless, string? RawText, int Count, int Listed, IReadOnlyList<SkippedTestClass> Classes);

/// <summary>The failed and skipped detail for one run.</summary>
/// <param name="FailedCases">Total failed cases in the run (may exceed what <paramref name="Failed"/> was built from).</param>
/// <param name="FailedTruncated">More failed cases exist than were read; the rows cover the first ones.</param>
public sealed record TestProblems(
    IReadOnlyList<FailedTestMethod> Failed, int FailedCases, bool FailedTruncated,
    IReadOnlyList<SkipReasonGroup> Skipped, int SkippedCases)
{
    public static readonly TestProblems None = new([], 0, false, [], 0);
}

public static class TestProblemGrouping
{
    /// <summary>Label for skips with no usable reason.</summary>
    public const string NoReasonLabel = "No reason given";

    public static IReadOnlyList<FailedTestMethod> GroupFailures(IEnumerable<FailedTestCase> cases) =>
        cases
            .Select(c => (Case: c, Name: TestNames.Parse(c.Name, c.ClassName)))
            .GroupBy(x => (x.Case.Assembly, x.Case.ClassName, x.Name.Method))
            .Select(g =>
            {
                var results = g.Select(x => TestNames.FirstLine(x.Case.Message))
                    .Where(m => m is not null)
                    .GroupBy(m => m!, StringComparer.Ordinal)
                    .OrderByDescending(r => r.Count())
                    .ToList();
                var args = g.Select(x => x.Name.Arguments).Where(a => a is not null).Select(a => a!)
                    .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
                return new FailedTestMethod(
                    g.Key.Assembly, g.Key.ClassName, g.Key.Method, g.Count(), args,
                    results.FirstOrDefault()?.Key, Math.Max(0, results.Count - 1),
                    g.Any(x => TestNames.IsSkipException(x.Case.Message)), args.Count > 0);
            })
            .OrderBy(m => m.Assembly, StringComparer.Ordinal)
            .ThenBy(m => m.ClassName, StringComparer.Ordinal)
            .ThenBy(m => m.Method, StringComparer.Ordinal)
            .ToList();

    /// <summary>
    /// Group skip counts (all of them, from SQL) and the listed names (capped per raw reason, from
    /// SQL) into reason groups, biggest first. Reasonless raw texts merge into one group, so the
    /// per-group listing is re-capped at <paramref name="listCap"/>.
    /// </summary>
    public static IReadOnlyList<SkipReasonGroup> GroupSkips(
        IEnumerable<(string? Reason, int Count)> counts, IEnumerable<SkippedTestCase> listed, int listCap)
    {
        static string Key(string? reason) => TestNames.IsReasonless(reason) ? "" : reason!.Trim();

        var byKey = counts.GroupBy(c => Key(c.Reason), StringComparer.Ordinal).ToList();
        var names = listed.GroupBy(c => Key(c.Reason), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

        return byKey.Select(g =>
            {
                var reasonless = g.Key.Length == 0;
                var raw = reasonless
                    ? g.Where(c => !string.IsNullOrWhiteSpace(c.Reason)).OrderByDescending(c => c.Count).Select(c => c.Reason!.Trim()).FirstOrDefault()
                    : null;
                var take = (names.TryGetValue(g.Key, out var n) ? n : [])
                    .OrderBy(c => c.Assembly, StringComparer.Ordinal)
                    .ThenBy(c => c.ClassName, StringComparer.Ordinal)
                    .ThenBy(c => c.Name, StringComparer.Ordinal)
                    .Take(listCap)
                    .ToList();
                var classes = take.GroupBy(c => (c.Assembly, c.ClassName))
                    .Select(cg => new SkippedTestClass(cg.Key.Assembly, cg.Key.ClassName, cg.Select(c => c.Name).ToList()))
                    .ToList();
                return new SkipReasonGroup(
                    reasonless ? NoReasonLabel : TestNames.FirstLine(g.Key) ?? g.Key,
                    reasonless, raw, g.Sum(c => c.Count), take.Count, classes);
            })
            .OrderByDescending(g => g.Count)
            .ThenBy(g => g.Label, StringComparer.Ordinal)
            .ToList();
    }
}
