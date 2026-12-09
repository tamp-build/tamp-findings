using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Risk;

// The Tests page's failed/skipped detail (TFND-274), kept in its own file so the category
// query's other sections stay untouched.
public sealed partial class CategoryFindingsQuery
{
    /// <summary>Failed cases read for grouping. A run with more is a broken build, not a list to read.</summary>
    public const int MaxFailedCases = 500;

    /// <summary>Test names listed per skip reason; the count is always the full one.</summary>
    public const int SkipListCap = 200;

    // Only the first line of a message is shown, so never haul a multi-kilobyte assertion diff
    // (or the stack trace, which stays stored as evidence and is not rendered) out of the DB.
    private const int MessageChars = 1000;

    /// <summary>
    /// Failed cases grouped per method and skipped cases grouped per reason, for one build.
    /// Skips are counted in SQL and only up to <see cref="SkipListCap"/> names per reason are
    /// read: a DB-less CI run skips ~800 cases and the page must not load them all to show a
    /// collapsed line.
    /// </summary>
    public async Task<TestProblems> TestProblemsAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return TestProblems.None;
        var reportIds = await db.TestRunReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId)).Select(r => r.Id).ToArrayAsync(ct);
        if (reportIds.Length == 0) return TestProblems.None;

        var cases = db.TestCaseResults.AsNoTracking().Where(c => reportIds.Contains(c.Suite!.TestRunReportId));

        var failedQ = cases.Where(c => c.Outcome == TestOutcome.Failed);
        var failed = await failedQ
            .OrderBy(c => c.Suite!.AssemblyName).ThenBy(c => c.Suite!.ClassName).ThenBy(c => c.Name)
            .Take(MaxFailedCases)
            .Select(c => new FailedTestCase(
                c.Suite!.AssemblyName, c.Suite!.ClassName, c.Name,
                c.ErrorMessage == null ? null : c.ErrorMessage.Substring(0, MessageChars)))
            .ToListAsync(ct);
        var failedCount = failed.Count < MaxFailedCases ? failed.Count : await failedQ.CountAsync(ct);

        var skippedQ = cases.Where(c => c.Outcome == TestOutcome.Skipped);
        var counts = await skippedQ
            .GroupBy(c => c.ErrorMessage)
            .Select(g => new { Reason = g.Key, Count = g.Count() })
            .ToListAsync(ct);

        IReadOnlyList<SkippedTestCase> listed = [];
        if (counts.Count > 0)
        {
            // Top-N per reason in one round trip. Raw SQL because EF translates neither top-N-per-group
            // shape here: GroupBy+SelectMany(Take) is refused outright, and Distinct+SelectMany (a
            // LATERAL join) throws inside the query compiler (KeyNotFound 'EmptyProjectionMember').
            var skippedOutcome = (int)TestOutcome.Skipped;
            var rows = await db.Database.SqlQuery<SkippedRow>($"""
                SELECT x."Reason", x."AssemblyName", x."ClassName", x."Name" FROM (
                    SELECT c."ErrorMessage" AS "Reason", s."AssemblyName", s."ClassName", c."Name",
                           ROW_NUMBER() OVER (PARTITION BY c."ErrorMessage" ORDER BY s."AssemblyName", s."ClassName", c."Name") AS rn
                    FROM "TestCaseResults" c
                    JOIN "TestSuiteResults" s ON s."Id" = c."TestSuiteResultId"
                    WHERE s."TestRunReportId" = ANY({reportIds}) AND c."Outcome" = {skippedOutcome}
                ) x
                WHERE x.rn <= {SkipListCap}
                """).ToListAsync(ct);
            listed = rows.Select(r => new SkippedTestCase(r.Reason, r.AssemblyName, r.ClassName, r.Name)).ToList();
        }

        return new TestProblems(
            TestProblemGrouping.GroupFailures(failed), failedCount, failedCount > failed.Count,
            TestProblemGrouping.GroupSkips(counts.Select(c => (c.Reason, c.Count)), listed, SkipListCap),
            counts.Sum(c => c.Count));
    }

    private sealed class SkippedRow
    {
        public string? Reason { get; init; }
        public string AssemblyName { get; init; } = "";
        public string ClassName { get; init; } = "";
        public string Name { get; init; } = "";
    }
}
