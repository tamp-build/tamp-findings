using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using CategoryPage = Tamp.Findings.Web.Components.Pages.CategoryDetail;

namespace Tamp.Findings.Integration.Tests;

// The Tests category page against a real database (TFND-274): failures grouped per method in a
// query that reads only the first slice of each message, skips grouped per reason with the names
// capped per group in SQL, and the page rendering both a be159b0-shaped run and a clean one.
[Collection(DatabaseCollection.Name)]
public sealed class TestsPageIntegrationTests(DatabaseFixture fx)
{
    private readonly DatabaseFixture _fx = fx;

    private const string Generic = "Exception of type 'Xunit.SkipException' was thrown.";
    private const string Stack = "   at Tamp.Findings.Integration.Tests.ProjectSettingsIntegrationTests.Refused(String repository) in /src/X.cs:line 42";
    private const string IntegrationAsm = "Acme.Integration.Tests";
    private const string IntegrationCls = "Acme.Integration.Tests.SettingsTests";
    private const string ApiAsm = "Acme.Api.Tests";
    private const string ApiCls = "Acme.Api.Tests.HubTests";

    // A be159b0-shaped run: a theory whose four cases "failed" with a skip exception (arguments
    // with dots, slashes and parens), one real multi-line failure, 205 reasonless skips (null and
    // the generic text mixed), 3 reasoned ones, and passes.
    private static async Task<string> SeedBrokenRunAsync(FindingsDbContext db, Guid projectId)
    {
        var sha = (Guid.NewGuid().ToString("N") + "00000000")[..40];
        var cv = new ComponentVersion { ProjectId = projectId, VersionString = "1.0.0", CommitSha = sha, BranchName = "main", CreatedAt = DateTimeOffset.UtcNow };
        db.ComponentVersions.Add(cv);
        var now = DateTimeOffset.UtcNow;
        var tr = new TestRunReport
        {
            ComponentVersionId = cv.Id, ToolName = "dotnet test (trx)", TotalCount = 218, PassedCount = 5, FailedCount = 5, SkippedCount = 208,
            DurationMs = 126_000, StartedAt = now.AddMinutes(-3), CompletedAt = now.AddMinutes(-1), IngestedAt = now,
        };
        db.TestRunReports.Add(tr);
        var integ = new TestSuiteResult { TestRunReportId = tr.Id, AssemblyName = IntegrationAsm, ClassName = IntegrationCls, TotalCount = 214, PassedCount = 1, FailedCount = 5, SkippedCount = 208 };
        var api = new TestSuiteResult { TestRunReportId = tr.Id, AssemblyName = ApiAsm, ClassName = ApiCls, TotalCount = 4, PassedCount = 4 };
        db.TestSuiteResults.AddRange(integ, api);

        foreach (var arg in new[] { "\"https://github.com/acme/x.git\"", "\"acme/\"", "\"f(x).y\"", "\"x\"" })
            db.TestCaseResults.Add(new TestCaseResult
            {
                TestSuiteResultId = integ.Id, Name = $"Refused(repository: {arg})", Outcome = TestOutcome.Failed,
                ErrorMessage = "Xunit.SkipException : " + Generic, ErrorStackTrace = Stack,
            });
        db.TestCaseResults.Add(new TestCaseResult
        {
            TestSuiteResultId = integ.Id, Name = "Counts_match", Outcome = TestOutcome.Failed,
            ErrorMessage = "Assert.Equal() Failure: Values differ\nExpected: 3\nActual:   4" + new string('x', 5_000), ErrorStackTrace = Stack,
        });
        for (var i = 0; i < 205; i++)
            db.TestCaseResults.Add(new TestCaseResult
            {
                TestSuiteResultId = integ.Id, Name = $"Db_case_{i:D3}(n: {i})", Outcome = TestOutcome.Skipped,
                ErrorMessage = i % 2 == 0 ? Generic : null,
            });
        for (var i = 0; i < 3; i++)
            db.TestCaseResults.Add(new TestCaseResult { TestSuiteResultId = integ.Id, Name = $"Needs_docker_{i}", Outcome = TestOutcome.Skipped, ErrorMessage = "Docker not available" });
        db.TestCaseResults.Add(new TestCaseResult { TestSuiteResultId = integ.Id, Name = "Passes", Outcome = TestOutcome.Passed });
        for (var i = 0; i < 4; i++)
            db.TestCaseResults.Add(new TestCaseResult { TestSuiteResultId = api.Id, Name = $"Api_{i}", Outcome = TestOutcome.Passed });
        await db.SaveChangesAsync();
        return sha;
    }

    [SkippableFact]
    public async Task Failures_group_per_method_and_skips_group_per_reason_with_the_names_capped_in_sql()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (_, pid) = await w.NewProjectAsync("tst");
        string sha;
        using (var scope = _fx.Scope()) sha = await SeedBrokenRunAsync(_fx.Db(scope), pid);

        using var s = _fx.Scope();
        var q = s.ServiceProvider.GetRequiredService<CategoryFindingsQuery>();
        var p = await q.TestProblemsAsync(pid, sha);

        Assert.Equal(5, p.FailedCases);
        Assert.False(p.FailedTruncated);
        Assert.Equal(2, p.Failed.Count);
        var theory = Assert.Single(p.Failed, m => m.Method == "Refused");
        Assert.Equal(4, theory.Cases);
        Assert.Contains("(repository: \"f(x).y\")", theory.Arguments);
        Assert.True(theory.SkipReportedAsFailure);
        Assert.True(theory.IsTheory);
        var real = Assert.Single(p.Failed, m => m.Method == "Counts_match");
        Assert.Equal("Assert.Equal() Failure: Values differ", real.Result);
        Assert.False(real.SkipReportedAsFailure);

        Assert.Equal(208, p.SkippedCases);
        Assert.Equal(2, p.Skipped.Count);
        var none = p.Skipped[0];
        Assert.True(none.Reasonless);
        Assert.Equal(205, none.Count);
        Assert.Equal(Generic, none.RawText);
        Assert.Equal(CategoryFindingsQuery.SkipListCap, none.Listed);
        Assert.Equal("Docker not available", p.Skipped[1].Label);
        Assert.Equal(3, p.Skipped[1].Count);
        Assert.Equal(3, p.Skipped[1].Listed);

        // Latest build resolves the same run; a project with no run has nothing.
        Assert.Equal(5, (await q.TestProblemsAsync(pid, null)).FailedCases);
        var (_, empty) = await w.NewProjectAsync("tst0");
        Assert.Same(TestProblems.None, await q.TestProblemsAsync(empty, null));
    }

    [SkippableFact]
    public async Task The_tests_page_renders_a_broken_run_as_a_summary_not_a_debugger()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, pid) = await w.NewProjectAsync("tsp");
        string sha;
        using (var scope = _fx.Scope()) sha = await SeedBrokenRunAsync(_fx.Db(scope), pid);

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha, ["Key"] = "tests" });

        Assert.Empty(page.Errors);
        var text = page.Text;
        Assert.Contains("Incomplete run", text);
        Assert.Contains("95% of the suite did not run.", text);
        Assert.Contains("Integration.Tests was skipped almost entirely.", text);
        Assert.Contains("5 cases in 2 methods", text);
        Assert.Contains("SettingsTests ›", text);
        Assert.Contains("×4", text);
        Assert.Contains("Looks like a skip reported as a failure: the method needs [SkippableTheory].", text);
        Assert.Contains("Stack traces are kept as evidence. Debug in your editor.", text);
        Assert.DoesNotContain("ProjectSettingsIntegrationTests.Refused(String repository)", text);   // the stored stack
        Assert.DoesNotContain("Expected: 3", text);                                                  // only the first line
        Assert.Contains("208 tests, 2 reasons", text);
        Assert.Contains("No reason given", text);
        Assert.Contains("Docker not available", text);
        Assert.Contains("+5 more", text);
        Assert.Contains("By test project", text);
        Assert.Contains("One row per commit", text);
        Assert.Contains("viewing", text);
    }

    [SkippableFact]
    public async Task A_clean_run_collapses_failed_and_skipped_to_one_line()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var w = await PageBWorld.GetAsync(_fx);
        var (name, _, sha) = await w.NewCleanProjectAsync("tsc");

        await using var page = await PageBRenderHost.RenderAsync<CategoryPage>(w,
            new Dictionary<string, object?> { ["Client"] = w.Client, ["Project"] = name, ["Sha"] = sha, ["Key"] = "tests" });

        Assert.Empty(page.Errors);
        Assert.Contains("Complete run", page.Text);
        Assert.Contains("Every test ran and passed.", page.Text);
        Assert.Contains("Failed · none", page.Text);
        Assert.Contains("Skipped · none", page.Text);
        Assert.DoesNotContain("Stack traces are kept", page.Text);
    }
}
