using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using static Tamp.Findings.Integration.Tests.ApiAHarness;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-289/290/291: tamp build runs (the former tamp-beacon role) posted as Tamp's raw NDJSON event stream.
/// A run is keyed by tamp's runId on the build: a new runId adds history, the same runId replaces.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class BuildRunIngestTests
{
    private readonly DatabaseFixture _fx;
    public BuildRunIngestTests(DatabaseFixture fx) => _fx = fx;

    private sealed record Ctx(HttpClient Http, string Client, string Project, Guid ProjectId, string Sha);

    private async Task<Ctx> SeedAsync()
    {
        var s = Sfx();
        Guid projectId, userId; string clientName, projectName;
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var user = new User { Login = $"bri-{s}", DisplayName = "b", Email = $"b{s}@e.test", IsApproved = true };
            var client = new Client { Name = $"bri-c-{s}" };
            var project = new Project { ClientId = client.Id, Name = $"bri-p-{s}" };
            db.Users.Add(user); db.Clients.Add(client); db.Projects.Add(project);
            await db.SaveChangesAsync();
            (projectId, userId, clientName, projectName) = (project.Id, user.Id, client.Name, project.Name);
        }
        string token;
        using (var scope = _fx.Scope())
            token = (await scope.ServiceProvider.GetRequiredService<IngestTokenService>()
                .MintProjectTokenAsync(projectId, "bri", userId, default)).Plaintext;
        var http = _fx.Factory!.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new Ctx(http, clientName, projectName, projectId, "be159b0" + s + new string('0', 25));
    }

    private static string Line(string runId, int seq, string at, string type, string payload) =>
        $$"""{"schemaVersion":"1.0","ts":"{{at}}","type":"{{type}}","buildId":"b-{{runId}}","runId":"{{runId}}","traceId":"t","spanId":"s{{seq}}","workerId":"w","seq":{{seq}},"payload":{{payload}}}""";

    private static string Succeeded(string runId, string day = "2026-12-09") => string.Join('\n',
        Line(runId, 1, $"{day}T13:56:22Z", "build.started", """{"requestedTargets":["Ci"]}"""),
        Line(runId, 2, $"{day}T13:56:23Z", "target.started", """{"target":"Compile"}"""),
        Line(runId, 3, $"{day}T13:57:23Z", "target.finished", """{"target":"Compile","status":"success","durationMs":60000}"""),
        Line(runId, 4, $"{day}T13:57:23.5Z", "diagnostic.emitted", """{"ruleId":"x","level":"note","message":"m"}"""),
        Line(runId, 5, $"{day}T13:57:24Z", "build.finished", """{"status":"succeeded","durationMs":62000,"exitCode":0,"targetsTotal":1,"succeeded":1}"""));

    private static string Failed(string runId, string day = "2026-12-09") => string.Join('\n',
        Line(runId, 1, $"{day}T15:00:00Z", "build.started", """{"requestedTargets":["Ci"]}"""),
        Line(runId, 2, $"{day}T15:00:01Z", "target.started", """{"target":"Compile"}"""),
        Line(runId, 3, $"{day}T15:00:31Z", "target.finished", """{"target":"Compile","status":"failure","durationMs":30000,"reason":"exit 1","outputTail":["secret-ish output"]}"""),
        Line(runId, 4, $"{day}T15:00:31.1Z", "target.finished", """{"target":"Test","status":"not_run","reason":"build already failed"}"""),
        Line(runId, 5, $"{day}T15:00:32Z", "build.finished", """{"status":"failed","durationMs":32000,"exitCode":1,"firstFailedTarget":"Compile","targetsTotal":2,"failed":1,"notRun":1}"""));

    private static async Task<HttpResponseMessage> PostAsync(Ctx c, string body, string? flavor = null, string? ciRunUrl = null)
    {
        var url = $"/ingest/build-run?client={Uri.EscapeDataString(c.Client)}&project={Uri.EscapeDataString(c.Project)}&version=1.0.0&commitSha={c.Sha}&branch=main"
            + (flavor is null ? "" : $"&flavor={flavor}")
            + (ciRunUrl is null ? "" : $"&ciRunUrl={Uri.EscapeDataString(ciRunUrl)}");
        return await c.Http.PostAsync(url, new StringContent(body, Encoding.UTF8, "application/x-ndjson"));
    }

    private static async Task<JsonElement> PostOkAsync(Ctx c, string body, string? flavor = null, string? ciRunUrl = null)
    {
        var resp = await PostAsync(c, body, flavor, ciRunUrl);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<JsonElement>()).Clone();
    }

    [SkippableFact]
    public async Task A_stream_is_stored_as_a_run_with_its_targets_and_accounted_for()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        var body = await PostOkAsync(c, Succeeded("r1"));

        Assert.Equal(5, body.GetProperty("linesRead").GetInt32());
        Assert.Equal(1, body.GetProperty("linesIgnored").GetInt32());
        var run = body.GetProperty("runs")[0];
        Assert.Equal("succeeded", run.GetProperty("status").GetString());
        Assert.False(run.GetProperty("replaced").GetBoolean());
        Assert.Equal(c.Sha, body.GetProperty("build").GetProperty("commitSha").GetString());

        using var scope = _fx.Scope();
        var stored = await _fx.Db(scope).BuildRuns.AsNoTracking().Include(r => r.Targets)
            .SingleAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId);
        Assert.Equal(("r1", "b-r1", "succeeded", 62000d, 0), (stored.RunId, stored.TampBuildId, stored.Status, stored.DurationMs!.Value, stored.ExitCode!.Value));
        Assert.Equal(["Ci"], stored.RequestedTargets);
        var t = Assert.Single(stored.Targets);
        Assert.Equal(("Compile", "success", 60000d), (t.Name, t.Status, t.DurationMs!.Value));
    }

    [SkippableFact]
    public async Task The_same_runId_replaces_and_a_new_runId_adds_history()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        await PostOkAsync(c, Succeeded("r1"));
        var again = await PostOkAsync(c, Succeeded("r1"));
        Assert.True(again.GetProperty("runs")[0].GetProperty("replaced").GetBoolean());
        await PostOkAsync(c, Failed("r2"));

        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var runs = await db.BuildRuns.AsNoTracking().Include(r => r.Targets)
            .Where(r => r.ComponentVersion!.ProjectId == c.ProjectId).OrderBy(r => r.StartedAt).ToListAsync();
        Assert.Equal(["r1", "r2"], runs.Select(r => r.RunId));
        Assert.Single(runs[0].Targets);   // replaced, not appended
        Assert.Equal(["Compile", "Test"], runs[1].Targets.OrderBy(t => t.Order).Select(t => t.Name));
        Assert.Equal(2, await db.BuildRunTargets.CountAsync(t => t.BuildRunId == runs[1].Id));
    }

    [SkippableFact]
    public async Task Concatenated_streams_in_one_post_record_every_run()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        var body = await PostOkAsync(c, Succeeded("r1") + "\n" + Failed("r2"));

        Assert.Equal(["succeeded", "failed"], body.GetProperty("runs").EnumerateArray().Select(r => r.GetProperty("status").GetString()));
        using var scope = _fx.Scope();
        Assert.Equal(2, await _fx.Db(scope).BuildRuns.CountAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId));
    }

    [SkippableFact]
    public async Task Read_back_reports_the_latest_run_by_start_time_with_its_failed_targets()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        await PostOkAsync(c, Failed("r-late"));                       // 15:00
        await PostOkAsync(c, Succeeded("r-early"));                   // 13:56, uploaded second

        var evidence = await c.Http.GetFromJsonAsync<JsonElement>($"/ingest/builds/{c.Sha}");
        var section = Assert.Single(evidence.GetProperty("builds").EnumerateArray().ToList()).GetProperty("buildRuns");
        Assert.Equal(2, section.GetProperty("runs").GetInt32());
        Assert.Equal("r-late", section.GetProperty("latestRunId").GetString());
        Assert.Equal("failed", section.GetProperty("latestStatus").GetString());
        Assert.Equal(["Compile"], section.GetProperty("latestFailedTargets").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(2, section.GetProperty("latestTargets").GetInt32());
    }

    // ---------------------------------------------------------------- TFND-293: the buildRunSucceeded gate

    private async Task SetGatesAsync(Guid projectId, ProjectGatesConfig gates)
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        (await db.Projects.SingleAsync(p => p.Id == projectId)).GatesConfig = gates;
        await db.SaveChangesAsync();
    }

    private async Task<JsonElement> EvaluateAsync(Guid projectId)
    {
        var admin = Http(_fx, await UserAsync(_fx, admin: true));
        return await GetJsonAsync(admin, $"/projects/{projectId}/build-evaluation");
    }

    private static JsonElement Gate(JsonElement evaluation) =>
        evaluation.GetProperty("gates").EnumerateArray().Single(g => g.GetProperty("key").GetString() == GateKeys.BuildRunSucceeded);

    [SkippableFact]
    public async Task With_the_gate_on_the_build_evaluation_reads_the_latest_run_by_start_time()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        await SetGatesAsync(c.ProjectId, new ProjectGatesConfig
        {
            Gates = { [GateKeys.BuildRunSucceeded] = new GateConfig { Enabled = true } },
        });

        // A canonical build nobody posted a run for: unanswered, and it blocks.
        await VersionAsync(_fx, c.ProjectId, "0.9.0", createdAt: DateTimeOffset.UtcNow.AddHours(-1));
        var unknown = Gate(await EvaluateAsync(c.ProjectId));
        Assert.Equal("Unknown", unknown.GetProperty("verdict").GetString());
        Assert.Equal("no build-run posted", unknown.GetProperty("observed").GetString());
        Assert.True(unknown.GetProperty("blocks").GetBoolean());

        // The posted build is now the latest; its run failed at Compile.
        await PostOkAsync(c, Failed("r-late"));                                  // starts 15:00
        var eval = await EvaluateAsync(c.ProjectId);
        Assert.Equal(c.Sha, eval.GetProperty("current").GetProperty("commitSha").GetString());
        var failed = Gate(eval);
        Assert.Equal("Fail", failed.GetProperty("verdict").GetString());
        Assert.Equal("failed at Compile", failed.GetProperty("observed").GetString());
        Assert.True(failed.GetProperty("blocks").GetBoolean());

        // An older run uploaded afterwards is not the latest: still failed.
        await PostOkAsync(c, Succeeded("r-early"));                              // started 13:56, uploaded second
        Assert.Equal("Fail", Gate(await EvaluateAsync(c.ProjectId)).GetProperty("verdict").GetString());

        // A re-run that started later and succeeded clears it.
        await PostOkAsync(c, Succeeded("r-rerun", day: "2026-12-10"));
        var passed = Gate(await EvaluateAsync(c.ProjectId));
        Assert.Equal("Pass", passed.GetProperty("verdict").GetString());
        Assert.Equal("succeeded", passed.GetProperty("observed").GetString());
        Assert.False(passed.GetProperty("blocks").GetBoolean());

        // Another build (flavor) of the same commit failing is not hidden by this one's success.
        await PostOkAsync(c, Failed("r-web", day: "2026-12-10"), flavor: "web");
        var flavor = Gate(await EvaluateAsync(c.ProjectId));
        Assert.Equal("Fail", flavor.GetProperty("verdict").GetString());
        Assert.Equal("failed at Compile", flavor.GetProperty("observed").GetString());
        Assert.Contains("web: failed at Compile", flavor.GetProperty("reason").GetString());
    }

    [SkippableFact]
    public async Task With_the_gate_off_a_failed_run_changes_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();   // no gates configured: the shipped default

        await PostOkAsync(c, Succeeded("r1"));
        var before = await EvaluateAsync(c.ProjectId);
        await PostOkAsync(c, Failed("r2", day: "2026-12-10"));
        var after = await EvaluateAsync(c.ProjectId);

        var gate = Gate(after);
        Assert.False(gate.GetProperty("enabled").GetBoolean());
        Assert.False(gate.GetProperty("blocks").GetBoolean());
        Assert.Equal(before.GetProperty("gatesBlocking").GetInt32(), after.GetProperty("gatesBlocking").GetInt32());
        Assert.Equal(before.GetProperty("gatesEnabled").GetInt32(), after.GetProperty("gatesEnabled").GetInt32());
    }

    [SkippableFact]
    public async Task A_build_run_ingest_refreshes_the_commits_score_snapshot()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        await PostOkAsync(c, Failed("r1"));

        using var scope = _fx.Scope();
        var snap = await _fx.Db(scope).ScoreSnapshots.AsNoTracking()
            .SingleAsync(x => x.ProjectId == c.ProjectId && x.CommitSha == c.Sha);
        Assert.True(snap.ComputedAt > DateTimeOffset.UtcNow.AddMinutes(-5));
    }

    [SkippableFact]
    public async Task A_cut_stream_is_stored_as_incomplete()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        var cut = string.Join('\n', Succeeded("r-cut").Split('\n').Take(2));

        var body = await PostOkAsync(c, cut);

        Assert.Equal("incomplete", body.GetProperty("runs")[0].GetProperty("status").GetString());
        using var scope = _fx.Scope();
        var run = await _fx.Db(scope).BuildRuns.AsNoTracking().Include(r => r.Targets).SingleAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId);
        Assert.Null(run.FinishedAt);
        Assert.Equal("incomplete", Assert.Single(run.Targets).Status);
    }

    [SkippableFact]
    public async Task Bad_streams_are_refused_and_store_nothing()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        var notJson = await PostAsync(c, Succeeded("r1") + "\n{oops");
        Assert.Equal(HttpStatusCode.BadRequest, notJson.StatusCode);
        Assert.Contains("line 6", await notJson.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(c, Succeeded("r1").Replace("\"1.0\"", "\"2.0\""))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(c, "\n\n")).StatusCode);
        var huge = await PostAsync(c, new string(' ', 5 * 1024 * 1024 + 10));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, huge.StatusCode);

        using var scope = _fx.Scope();
        Assert.Equal(0, await _fx.Db(scope).BuildRuns.CountAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId));
    }

    [SkippableFact]
    public async Task Without_an_ingest_token_the_post_is_unauthorized()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        c.Http.DefaultRequestHeaders.Authorization = null;
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostAsync(c, Succeeded("r1"))).StatusCode);
    }

    [SkippableFact]
    public async Task A_project_token_cannot_post_into_another_project()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var mine = await SeedAsync();
        var theirs = await SeedAsync();
        var crossed = mine with { Client = theirs.Client, Project = theirs.Project };

        var resp = await PostAsync(crossed, Succeeded("r1"));

        Assert.True(resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound, $"got {resp.StatusCode}");
        using var scope = _fx.Scope();
        Assert.Equal(0, await _fx.Db(scope).BuildRuns.CountAsync(r => r.ComponentVersion!.ProjectId == theirs.ProjectId));
    }

    [SkippableFact]
    public async Task Deleting_the_project_removes_its_runs()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        await PostOkAsync(c, Failed("r1"));

        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var runId = (await db.BuildRuns.SingleAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId)).Id;
        await db.Projects.Where(p => p.Id == c.ProjectId).ExecuteDeleteAsync();
        Assert.False(await db.BuildRuns.AnyAsync(r => r.Id == runId));
        Assert.False(await db.BuildRunTargets.AnyAsync(t => t.BuildRunId == runId));
    }

    // ---------------------------------------------------------------- TFND-297: the CI run link

    private const string GhRun = "https://github.com/tamp-build/tamp-syft/actions/runs/48395281130";

    private async Task<BuildRun> StoredRunAsync(Ctx c, string runId)
    {
        using var scope = _fx.Scope();
        return await _fx.Db(scope).BuildRuns.AsNoTracking()
            .SingleAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId && r.RunId == runId);
    }

    [SkippableFact]
    public async Task A_ci_run_url_is_stored_and_returned_in_the_response_and_the_read_back()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        var body = await PostOkAsync(c, Succeeded("r1"), ciRunUrl: GhRun);

        Assert.Equal(GhRun, body.GetProperty("runs")[0].GetProperty("ciRunUrl").GetString());
        Assert.Equal(GhRun, (await StoredRunAsync(c, "r1")).CiRunUrl);
        var evidence = await c.Http.GetFromJsonAsync<JsonElement>($"/ingest/builds/{c.Sha}");
        var section = Assert.Single(evidence.GetProperty("builds").EnumerateArray().ToList()).GetProperty("buildRuns");
        Assert.Equal(GhRun, section.GetProperty("latestCiRunUrl").GetString());
    }

    [SkippableFact]
    public async Task Without_a_ci_run_url_nothing_is_linked_and_the_contract_says_so()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        var body = await PostOkAsync(c, Succeeded("r1"));

        Assert.Equal(JsonValueKind.Null, body.GetProperty("runs")[0].GetProperty("ciRunUrl").ValueKind);
        Assert.Null((await StoredRunAsync(c, "r1")).CiRunUrl);
        var evidence = await c.Http.GetFromJsonAsync<JsonElement>($"/ingest/builds/{c.Sha}");
        var section = Assert.Single(evidence.GetProperty("builds").EnumerateArray().ToList()).GetProperty("buildRuns");
        Assert.Equal(JsonValueKind.Null, section.GetProperty("latestCiRunUrl").ValueKind);
    }

    [SkippableTheory]
    [InlineData("http://github.com/tamp-build/tamp-syft/actions/runs/1", "https")]
    [InlineData("/tamp-build/tamp-syft/actions/runs/1", "")]
    [InlineData("github.com/tamp-build/tamp-syft/actions/runs/1", "absolute")]
    [InlineData("javascript:alert(1)", "https")]
    [InlineData("https://github.com/a b", "whitespace")]
    [InlineData("", "empty")]
    public async Task A_bad_ci_run_url_is_refused_with_a_reason_and_stores_nothing(string url, string reason)
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();

        var resp = await PostAsync(c, Succeeded("r1"), ciRunUrl: url);

        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        var text = await resp.Content.ReadAsStringAsync();
        Assert.Contains("ciRunUrl", text);
        Assert.Contains(reason, text);
        using var scope = _fx.Scope();
        Assert.Equal(0, await _fx.Db(scope).BuildRuns.CountAsync(r => r.ComponentVersion!.ProjectId == c.ProjectId));
    }

    [SkippableFact]
    public async Task A_ci_run_url_over_512_characters_is_refused_and_512_is_kept_whole()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        var max = GhRun + "?x=" + new string('a', 512 - GhRun.Length - 3);
        Assert.Equal(512, max.Length);

        var tooLong = await PostAsync(c, Succeeded("r1"), ciRunUrl: max + "a");
        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);
        Assert.Contains("513 characters", await tooLong.Content.ReadAsStringAsync());

        await PostOkAsync(c, Succeeded("r1"), ciRunUrl: max);
        Assert.Equal(max, (await StoredRunAsync(c, "r1")).CiRunUrl);
    }

    [SkippableFact]
    public async Task A_re_post_replaces_the_ci_run_url_with_whatever_it_carries_including_none()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var c = await SeedAsync();
        const string attempt2 = GhRun + "/attempts/2";

        // No URL, then a re-post with one: set.
        await PostOkAsync(c, Succeeded("r1"));
        var set = await PostOkAsync(c, Succeeded("r1"), ciRunUrl: GhRun);
        Assert.True(set.GetProperty("runs")[0].GetProperty("replaced").GetBoolean());
        Assert.Equal(GhRun, (await StoredRunAsync(c, "r1")).CiRunUrl);

        // A different URL: replaced, not kept.
        await PostOkAsync(c, Succeeded("r1"), ciRunUrl: attempt2);
        Assert.Equal(attempt2, (await StoredRunAsync(c, "r1")).CiRunUrl);

        // A re-post without one: cleared, like every other field the new upload no longer carries.
        var cleared = await PostOkAsync(c, Succeeded("r1"));
        Assert.True(cleared.GetProperty("runs")[0].GetProperty("replaced").GetBoolean());
        Assert.Null((await StoredRunAsync(c, "r1")).CiRunUrl);

        // A refused URL on a re-post leaves the stored run exactly as it was.
        await PostOkAsync(c, Succeeded("r1"), ciRunUrl: GhRun);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(c, Failed("r1"), ciRunUrl: "http://x.test/run")).StatusCode);
        var kept = await StoredRunAsync(c, "r1");
        Assert.Equal((GhRun, "succeeded"), (kept.CiRunUrl, kept.Status));
    }
}
