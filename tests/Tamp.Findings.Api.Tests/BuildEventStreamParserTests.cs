using Tamp.Findings.Api.Ingest.Raw;
using Xunit;

namespace Tamp.Findings.Api.Tests;

// TFND-289: Tamp's NDJSON event stream (ADR 0019 `#0b`) -> build runs. The first fixture is a real stream from
// `dotnet run --project build -- Info --events …` on this repo (tamp 1.x, 2026-12-09), with workerId and
// worktree replaced: they carry a login and a local path, and findings doesn't keep either.
public class BuildEventStreamParserTests
{
    private const string RealInfoRun = """
        {"schemaVersion":"1.0","ts":"2026-12-09T13:56:22.4474888+00:00","type":"build.started","buildId":"9b7d204c49684b7d8261a7b8fa13c845","runId":"4d1bc0bda89e4b25aafc1a2211decd47","traceId":"9b7d204c49684b7d8261a7b8fa13c845","spanId":"65e17bdccf1f2f94","workerId":"human:fixture","seq":1,"payload":{"$type":"build.started","requestedTargets":["Info"],"executionClosure":["Info"],"worktree":"/work","enforcementMode":"off"}}
        {"schemaVersion":"1.0","ts":"2026-12-09T13:56:22.4878221+00:00","type":"target.started","buildId":"9b7d204c49684b7d8261a7b8fa13c845","runId":"4d1bc0bda89e4b25aafc1a2211decd47","targetId":"Info","traceId":"9b7d204c49684b7d8261a7b8fa13c845","spanId":"18b91241d46dd14f","parentSpanId":"65e17bdccf1f2f94","workerId":"human:fixture","seq":2,"payload":{"$type":"target.started","target":"Info"}}
        {"schemaVersion":"1.0","ts":"2026-12-09T13:56:22.5128751+00:00","type":"target.finished","buildId":"9b7d204c49684b7d8261a7b8fa13c845","runId":"4d1bc0bda89e4b25aafc1a2211decd47","targetId":"Info","traceId":"9b7d204c49684b7d8261a7b8fa13c845","spanId":"18b91241d46dd14f","parentSpanId":"65e17bdccf1f2f94","workerId":"human:fixture","seq":3,"payload":{"$type":"target.finished","target":"Info","status":"success","durationMs":24.2202}}
        {"schemaVersion":"1.0","ts":"2026-12-09T13:56:22.540292+00:00","type":"diagnostic.emitted","buildId":"9b7d204c49684b7d8261a7b8fa13c845","runId":"4d1bc0bda89e4b25aafc1a2211decd47","traceId":"9b7d204c49684b7d8261a7b8fa13c845","spanId":"2702daca0cfd73a1","parentSpanId":"65e17bdccf1f2f94","workerId":"human:fixture","seq":4,"payload":{"$type":"diagnostic.emitted","ruleId":"tamp.produces.none","level":"note","message":"1 target(s) ran but none declared Produces"}}
        {"schemaVersion":"1.0","ts":"2026-12-09T13:56:22.5406568+00:00","type":"build.finished","buildId":"9b7d204c49684b7d8261a7b8fa13c845","runId":"4d1bc0bda89e4b25aafc1a2211decd47","traceId":"9b7d204c49684b7d8261a7b8fa13c845","spanId":"65e17bdccf1f2f94","workerId":"human:fixture","seq":5,"payload":{"$type":"build.finished","status":"succeeded","durationMs":81.4367,"exitCode":0,"targetsTotal":1,"succeeded":1,"failed":0,"skipped":0,"notRun":0,"commandsTotal":0,"cancelled":0}}
        """;

    // Shape per Tamp.Core's TargetFinishedPayload / BuildFinishedPayload for a failed Compile that stopped Test.
    internal static string FailedRun(string runId = "run-failed", string buildId = "b-failed") => $$$"""
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:00Z","type":"build.started","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s1","workerId":"w","seq":1,"payload":{"$type":"build.started","requestedTargets":["Test"],"executionClosure":["Restore","Compile","Test"]}}
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:00.1Z","type":"target.started","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s2","workerId":"w","seq":2,"payload":{"$type":"target.started","target":"Restore"}}
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:05Z","type":"target.finished","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s2","workerId":"w","seq":3,"payload":{"$type":"target.finished","target":"Restore","status":"success","durationMs":4900}}
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:05.1Z","type":"target.started","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s3","workerId":"w","seq":4,"payload":{"$type":"target.started","target":"Compile"}}
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:05.2Z","type":"tool.invoked","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s4","workerId":"w","seq":5,"payload":{"$type":"tool.invoked","tool":"dotnet","argvRedacted":["build"]}}
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:35Z","type":"target.finished","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s3","workerId":"w","seq":6,"payload":{"$type":"target.finished","target":"Compile","status":"failure","durationMs":29900,"reason":"exit 1","outputTail":["error CS1002: ; expected"]}}
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:35.1Z","type":"target.finished","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s5","workerId":"w","seq":7,"payload":{"$type":"target.finished","target":"Test","status":"not_run","reason":"build already failed"}}
        {"schemaVersion":"1.0","ts":"2026-12-09T14:00:35.2Z","type":"build.finished","buildId":"{{{buildId}}}","runId":"{{{runId}}}","traceId":"t","spanId":"s1","workerId":"w","seq":8,"payload":{"$type":"build.finished","status":"failed","durationMs":35200,"exitCode":1,"firstFailedTarget":"Compile","targetsTotal":3,"succeeded":1,"failed":1,"skipped":0,"notRun":1,"cancelled":0}}
        """;

    [Fact]
    public void Real_stream_parses_to_one_succeeded_run()
    {
        var r = BuildEventStreamParser.Parse(RealInfoRun);

        Assert.Equal(5, r.LinesRead);
        Assert.Equal(1, r.LinesIgnored);   // diagnostic.emitted
        var run = Assert.Single(r.Runs);
        Assert.Equal("4d1bc0bda89e4b25aafc1a2211decd47", run.RunId);
        Assert.Equal("9b7d204c49684b7d8261a7b8fa13c845", run.BuildId);
        Assert.Equal("1.0", run.SchemaVersion);
        Assert.Equal("succeeded", run.Status);
        Assert.Equal(81.4367, run.DurationMs);
        Assert.Equal(0, run.ExitCode);
        Assert.Equal(["Info"], run.RequestedTargets);
        Assert.Equal(DateTimeOffset.Parse("2026-12-09T13:56:22.4474888+00:00"), run.StartedAt);
        Assert.Equal(DateTimeOffset.Parse("2026-12-09T13:56:22.5406568+00:00"), run.FinishedAt);
        var t = Assert.Single(run.Targets);
        Assert.Equal(("Info", "success", 24.2202), (t.Name, t.Status, t.DurationMs!.Value));
        Assert.Equal(DateTimeOffset.Parse("2026-12-09T13:56:22.4878221+00:00"), t.StartedAt);
    }

    [Fact]
    public void Failed_run_keeps_target_order_reasons_and_counts()
    {
        var r = BuildEventStreamParser.Parse(FailedRun());

        Assert.Equal(1, r.LinesIgnored);   // tool.invoked
        var run = Assert.Single(r.Runs);
        Assert.Equal("failed", run.Status);
        Assert.Equal(1, run.ExitCode);
        Assert.Equal("Compile", run.FirstFailedTarget);
        Assert.Equal((3, 1, 1, 0, 1, 0), (run.TargetsTotal, run.Succeeded, run.Failed, run.Skipped, run.NotRun, run.Cancelled));
        Assert.Equal(["Restore", "Compile", "Test"], run.Targets.Select(t => t.Name));
        Assert.Equal(["success", "failure", "not_run"], run.Targets.Select(t => t.Status));
        Assert.Equal("exit 1", run.Targets[1].Reason);
        Assert.Null(run.Targets[2].StartedAt);   // never ran
        Assert.Null(run.Targets[2].DurationMs);
    }

    [Fact]
    public void Concatenated_streams_give_one_run_each_in_upload_order()
    {
        var r = BuildEventStreamParser.Parse(RealInfoRun + "\n" + FailedRun());

        Assert.Equal(["4d1bc0bda89e4b25aafc1a2211decd47", "run-failed"], r.Runs.Select(x => x.RunId));
        Assert.Equal(13, r.LinesRead);
    }

    [Fact]
    public void A_line_repeated_in_a_run_is_ignored_not_double_counted()
    {
        var r = BuildEventStreamParser.Parse(FailedRun() + "\n" + FailedRun());

        var run = Assert.Single(r.Runs);
        Assert.Equal(3, run.Targets.Count);
        Assert.Equal(16, r.LinesRead);
        Assert.Equal(8 + 1, r.LinesIgnored);   // the whole second copy as duplicates, plus the first copy's tool.invoked
    }

    [Fact]
    public void No_build_finished_is_incomplete_never_success()
    {
        var cut = string.Join('\n', FailedRun().Split('\n').Take(5));   // stops after Compile started
        var run = Assert.Single(BuildEventStreamParser.Parse(cut).Runs);

        Assert.Equal("incomplete", run.Status);
        Assert.Null(run.FinishedAt);
        Assert.Null(run.DurationMs);
        Assert.Equal(["success", "incomplete"], run.Targets.Select(t => t.Status));
        Assert.Equal("no build.finished event in the stream", run.Reason);
    }

    [Fact]
    public void Crlf_bom_and_blank_lines_are_tolerated()
    {
        var text = string.Join("\r\n", RealInfoRun.Split('\n')) + "\r\n\r\n";
        var r = BuildEventStreamParser.Parse(text);
        Assert.Equal("succeeded", Assert.Single(r.Runs).Status);
        Assert.Equal(5, r.LinesRead);
    }

    [Fact]
    public void Unknown_fields_and_event_types_do_not_reject_the_stream()
    {
        var text = RealInfoRun.Replace("\"seq\":5,", "\"seq\":5,\"somethingNew\":{\"x\":1},")
            + "\n" + """{"schemaVersion":"1.3","ts":"2026-12-09T13:56:23Z","type":"future.event","buildId":"9b7d204c49684b7d8261a7b8fa13c845","runId":"4d1bc0bda89e4b25aafc1a2211decd47","traceId":"t","spanId":"s","workerId":"w","seq":6,"payload":{}}""";
        var r = BuildEventStreamParser.Parse(text);
        Assert.Equal("succeeded", Assert.Single(r.Runs).Status);
        Assert.Equal(2, r.LinesIgnored);
    }

    [Theory]
    [InlineData("not json", "line 1: not JSON")]
    [InlineData("[1,2]", "line 1: not a JSON object")]
    [InlineData("""{"schemaVersion":"2.0","ts":"2026-12-09T14:00:00Z","type":"build.started","buildId":"b","runId":"r","seq":1}""", "unsupported event schema version '2.0'")]
    [InlineData("""{"schemaVersion":"1.0","ts":"2026-12-09T14:00:00Z","type":"build.started","buildId":"b","seq":1}""", "'runId' missing")]
    [InlineData("""{"schemaVersion":"1.0","ts":"yesterday","type":"build.started","buildId":"b","runId":"r","seq":1}""", "is not a timestamp")]
    [InlineData("""{"schemaVersion":"1.0","ts":"2026-12-09T14:00:00Z","type":"build.started","buildId":"b","runId":"r"}""", "seq missing")]
    public void Malformed_lines_are_rejected_with_the_line_number(string line, string expected)
    {
        var ex = Assert.Throws<BuildEventStreamParser.MalformedException>(() => BuildEventStreamParser.Parse(line));
        Assert.Contains(expected, ex.Message);
    }

    [Fact]
    public void Malformed_line_reports_its_real_line_number()
    {
        var ex = Assert.Throws<BuildEventStreamParser.MalformedException>(
            () => BuildEventStreamParser.Parse(RealInfoRun + "\n\n{oops"));
        Assert.StartsWith("line 7:", ex.Message);
    }

    [Fact]
    public void Empty_body_has_no_runs()
    {
        var r = BuildEventStreamParser.Parse("\n\n");
        Assert.Empty(r.Runs);
        Assert.Equal(0, r.LinesRead);
    }
}
