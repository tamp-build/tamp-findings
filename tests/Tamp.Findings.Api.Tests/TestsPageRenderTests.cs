using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Web.Components.Category;

namespace Tamp.Findings.Api.Tests;

// The Tests category page's sections (TFND-274), rendered from models shaped like the lab's
// be159b0 (broken: 4 skip-as-failure theory cases, 838 skips, 782 of them reasonless) and
// 374d4dd (healthy). Presentational components only — no database, so this suite owns them.
public class TestsPageRenderTests
{
    private const string Prefix = "Tamp.Findings.";
    private const string Generic = "Exception of type 'Xunit.SkipException' was thrown.";

    private static readonly IReadOnlyList<TestAssemblyRow> BrokenAssemblies =
    [
        new("Tamp.Findings.Integration.Tests", 853, 30, 4, 819),
        new("Tamp.Findings.Api.Tests", 297, 278, 0, 19),
        new("Tamp.Findings.Domain.Tests", 484, 484, 0, 0),
        new("Tamp.Findings.Application.Tests", 209, 209, 0, 0),
        new("Tamp.Findings.ApiBGate.Tests", 23, 23, 0, 0),
    ];

    private static TestsSummary Broken => new(1866, 1024, 4, 838, [], "dotnet test (trx)", null,
        new DateTimeOffset(2026, 12, 8, 22, 51, 0, TimeSpan.Zero), 123_732, 229, 5, BrokenAssemblies);

    private static TestsSummary Healthy => new(1877, 1877, 0, 0, [], "dotnet test (trx)", null,
        new DateTimeOffset(2026, 12, 9, 0, 34, 0, TimeSpan.Zero), 523_867, 229, 5,
        [new("Tamp.Findings.Integration.Tests", 853, 853, 0, 0)]);

    private static async Task<string> RenderAsync<T>(Dictionary<string, object?> parameters) where T : IComponent
    {
        await using var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        await using var renderer = new HtmlRenderer(services, services.GetRequiredService<ILoggerFactory>());
        return await renderer.Dispatcher.InvokeAsync(async () =>
            // Decoded: the renderer entity-encodes "·" and quotes, and the assertions read as text.
            System.Net.WebUtility.HtmlDecode((await renderer.RenderComponentAsync<T>(ParameterView.FromDictionary(parameters))).ToHtmlString()));
    }

    [Fact]
    public async Task A_mostly_skipped_run_reads_incomplete_and_names_the_project_that_did_not_run()
    {
        var html = await RenderAsync<TestRunSummary>(new() { ["Summary"] = Broken, ["Prefix"] = Prefix });

        Assert.Contains("Incomplete run", html, StringComparison.Ordinal);
        Assert.Contains("45% of the suite did not run.", html, StringComparison.Ordinal);
        Assert.Contains("Integration.Tests was skipped almost entirely.", html, StringComparison.Ordinal);
        Assert.DoesNotContain("Complete run", html, StringComparison.Ordinal);
        // One bar, three segments; the skipped one is the hatched class.
        Assert.Contains("testbar__skip", html, StringComparison.Ordinal);
        Assert.Contains("testbar__fail", html, StringComparison.Ordinal);
        Assert.Contains("54.9% passed, 0.2% failed, 44.9% skipped", html, StringComparison.Ordinal);
        Assert.Contains("dotnet test (trx) · 5 test projects · 229 classes · 2.1 min", System.Text.RegularExpressions.Regex.Replace(html, @"\s+", " "), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_clean_run_reads_complete_with_no_fail_or_skip_segments()
    {
        var html = await RenderAsync<TestRunSummary>(new() { ["Summary"] = Healthy });

        Assert.Contains("Complete run", html, StringComparison.Ordinal);
        Assert.Contains("Every test ran and passed.", html, StringComparison.Ordinal);
        Assert.DoesNotContain("testbar__skip", html, StringComparison.Ordinal);
        Assert.DoesNotContain("testbar__fail", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failing_run_with_few_skips_reads_failing()
    {
        var s = new TestsSummary(100, 95, 3, 2, []);
        var html = await RenderAsync<TestRunSummary>(new() { ["Summary"] = s });
        Assert.Contains("Failing", html, StringComparison.Ordinal);
        Assert.Contains("3 tests failed.", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Theory_cases_render_as_one_row_with_arguments_and_the_skip_hint_and_no_stack_trace()
    {
        var methods = TestProblemGrouping.GroupFailures(
            new[] { "\"tamp-findings\"", "\"tamp-build/\"", "\"https://github.com/tamp-build/tamp-findings\"", "\"tamp-build/tamp-findings.git/tree/main\"" }
                .Select(a => new FailedTestCase(
                    "Tamp.Findings.Integration.Tests", "Tamp.Findings.Integration.Tests.ProjectSettingsIntegrationTests",
                    $"Anything_that_is_not_owner_slash_name_is_refused(repository: {a})", "Xunit.SkipException : " + Generic)));

        var html = await RenderAsync<FailedTests>(new() { ["Methods"] = methods, ["FailedCases"] = 4, ["Prefix"] = Prefix });

        Assert.Contains("· 4 cases in 1 method", html, StringComparison.Ordinal);
        Assert.Contains("Stack traces are kept as evidence. Debug in your editor.", html, StringComparison.Ordinal);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(html, "<tr>").Skip(1));   // header row + one method row
        Assert.Contains("×4", html, StringComparison.Ordinal);
        Assert.Contains("ProjectSettingsIntegrationTests ›", html, StringComparison.Ordinal);
        Assert.DoesNotContain(">Tamp.Findings.Integration.Tests.ProjectSettingsIntegrationTests", html, StringComparison.Ordinal);
        Assert.Contains("<span class=\"testprefix\">Tamp.Findings.</span>Integration.Tests", html, StringComparison.Ordinal);
        Assert.Contains("(repository: \"tamp-build/tamp-findings.git/tree/main\")", html, StringComparison.Ordinal);
        Assert.Contains("Looks like a skip reported as a failure: the method needs [SkippableTheory].", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<pre", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<details", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Skips_group_by_reason_collapsed_with_the_reasonless_group_called_out()
    {
        var groups = TestProblemGrouping.GroupSkips(
            [(Generic, 782), ("TAMP_FINDINGS_TEST_DB not set", 56)],
            [new(Generic, "Tamp.Findings.Integration.Tests", "Tamp.Findings.Integration.Tests.PoamTests", "A_missing_date(payload: \"31/31/2026\")"),
             new("TAMP_FINDINGS_TEST_DB not set", "Tamp.Findings.Api.Tests", "Tamp.Findings.Api.Tests.HubRenderConcurrencyTests", "Renders")],
            200);

        var html = await RenderAsync<SkippedTests>(new()
        {
            ["Groups"] = groups, ["SkippedCases"] = 838, ["Assemblies"] = BrokenAssemblies, ["Prefix"] = Prefix,
        });

        Assert.Contains("· 838 tests, 2 reasons", html, StringComparison.Ordinal);
        Assert.Contains("Integration.Tests 819 · Api.Tests 19", html, StringComparison.Ordinal);
        Assert.Contains("No reason given", html, StringComparison.Ordinal);
        Assert.Contains("· \"Exception of type 'Xunit.SkipException' was thrown.\"", html, StringComparison.Ordinal);
        Assert.Contains("TAMP_FINDINGS_TEST_DB not set", html, StringComparison.Ordinal);
        // Native disclosure, collapsed by default — no round trip to expand.
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Count(html, "<details class=\"testskip\">"));
        Assert.DoesNotContain(" open", html, StringComparison.Ordinal);
        // Biggest group first, and the listed names stop at what was read.
        Assert.True(html.IndexOf("782", StringComparison.Ordinal) < html.IndexOf(">56<", StringComparison.Ordinal));
        Assert.Contains("+781 more", html, StringComparison.Ordinal);
        Assert.Contains("PoamTests", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task History_marks_the_viewed_commit_and_draws_a_bar_per_measured_commit()
    {
        const string viewed = "be159b0d0035eeecf65b04fec535cf9a0ac4ebea";
        var at = new DateTimeOffset(2026, 12, 8, 22, 51, 0, TimeSpan.Zero);
        var page = new CommitHistoryPage<TestScanHistoryRow>(
        [
            new("374d4dd78091e3e9a71a75cddc247f184529f884", at.AddHours(2), true, "dotnet test (trx)", 1877, 1877, 0, 0, 94.7),
            new(viewed, at, true, "dotnet test (trx)", 1866, 1024, 4, 838, 29.1),
            new("cd37b54aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", at.AddDays(-18), false, null, 0, 0, 0, 0, null),
        ], at.AddDays(-90), false);

        var html = await RenderAsync<TestHistoryTable>(new()
        {
            ["Page"] = page, ["CurrentSha"] = viewed, ["Client"] = "BrewingCoder", ["Project"] = "tamp-findings",
        });

        Assert.Contains("One row per commit · last 90 days ·", html, StringComparison.Ordinal);
        Assert.Contains("class=\"is-current\"", html, StringComparison.Ordinal);
        Assert.Contains("be159b0", html, StringComparison.Ordinal);
        Assert.Contains("· viewing", html, StringComparison.Ordinal);
        Assert.Contains("href=\"/c/BrewingCoder/p/tamp-findings/build/374d4dd78091e3e9a71a75cddc247f184529f884/score/tests\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"build/{viewed}/score/tests", html, StringComparison.Ordinal);   // the viewed row is not a link to itself
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Count(html, "class=\"testbar testbar--sm\""));
        Assert.Contains("no run", html, StringComparison.Ordinal);
    }
}
