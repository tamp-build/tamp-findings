using System.Globalization;
using Tamp.Findings.Application.Risk;

namespace Tamp.Findings.Web.Components.Category;

/// <summary>Wording and tones shared by the Tests page components (TFND-274).</summary>
public static class TestRunText
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static string N(int n) => n.ToString("N0", Inv);

    public static string Plural(int n, string one, string many) => $"{N(n)} {(n == 1 ? one : many)}";

    public static string Duration(double ms) =>
        ms >= 60_000 ? (ms / 60_000).ToString("F1", Inv) + " min"
        : ms >= 1_000 ? (ms / 1_000).ToString("F1", Inv) + " s"
        : ms.ToString("F0", Inv) + " ms";

    public static string Short(string? sha) => sha is { Length: > 7 } ? sha[..7] : (sha ?? "—");

    /// <summary>The assembly with the run's shared prefix removed ("Integration.Tests").</summary>
    public static string Unprefixed(string assembly, string prefix) =>
        prefix.Length > 0 && assembly.StartsWith(prefix, StringComparison.Ordinal) && assembly.Length > prefix.Length
            ? assembly[prefix.Length..]
            : assembly;

    public static string StateLabel(TestRunState s) => s switch
    {
        TestRunState.Complete => "Complete run",
        TestRunState.PassedWithSkips => "Passed with skips",
        TestRunState.Failing => "Failing",
        TestRunState.Incomplete => "Incomplete run",
        _ => "Empty run",
    };

    public static string StateTone(TestRunState s) => s switch
    {
        TestRunState.Complete or TestRunState.PassedWithSkips => "var(--color-pass)",
        TestRunState.Incomplete => "var(--color-medium)",
        _ => "var(--color-critical)",
    };

    public static string CountTone(int n, string tone) => n > 0 ? tone : "var(--color-neutral-500)";

    /// <summary>Segment widths for a pass/fail/skip bar, as invariant CSS percentages.</summary>
    public static (string Pass, string Fail, string Skip) Widths(int total, int passed, int failed, int skipped)
    {
        static string P(double v) => v.ToString("0.###", Inv) + "%";
        return total <= 0 ? ("0%", "0%", "0%") : (P(100.0 * passed / total), P(100.0 * failed / total), P(100.0 * skipped / total));
    }

    public static string BarLabel(int total, int passed, int failed, int skipped)
    {
        if (total <= 0) return "no tests";
        static string P(double v) => v.ToString("0.#", Inv) + "%";
        return $"{P(100.0 * passed / total)} passed, {P(100.0 * failed / total)} failed, {P(100.0 * skipped / total)} skipped";
    }
}
