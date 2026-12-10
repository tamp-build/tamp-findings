using System.Text;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Api.Authentication;
using Tamp.Findings.Api.Contracts;
using Tamp.Findings.Api.Ingest;
using Tamp.Findings.Api.Ingest.Raw;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Api.Endpoints;

// TFND-289: tamp build runs — the build status and timing tamp-beacon used to hold. The body is Tamp's raw
// NDJSON event stream (the --events file, unmodified), parsed here: Tamp owns the event format, the client
// stays thin (same precedent as the raw TRX / JUnit / Cobertura routes).
public static class BuildRunIngestEndpoints
{
    public static IEndpointRouteBuilder MapBuildRunIngest(this IEndpointRouteBuilder app)
    {
        app.MapPost("/ingest/build-run", IngestAsync)
           .WithName("IngestBuildRun")
           .WithIngestContract<BuildRunIngestResponse>(
               "Ingest a tamp build run: POST Tamp's raw NDJSON event stream (the --events / TAMP_EVENTS file, unmodified; several runs may be concatenated into one body). The server keeps each run's outcome, timing and per-target results. A run is keyed by its tamp runId: posting the same runId again replaces that run, a new runId adds one, so re-runs of a commit build up a history. A stream with no build.finished is stored as 'incomplete', never as success. Hierarchy comes from the query string (client, project, version required; commitSha, branch, buildId, pullRequestRef, flavor optional). Optional ciRunUrl links the run(s) in this body to the CI run that produced them: an absolute https URL (or http, when its origin is a source host registered and enabled on this instance) of at most 512 characters with no whitespace, otherwise 400. A re-post of a runId replaces the whole run, its ciRunUrl included: re-posting without one clears it. Requires Authorization: Bearer cli_… or prj_… ingest token.")
           .Accepts<string>("application/x-ndjson", "application/jsonl", "text/plain", "application/octet-stream")
           .AllowAnonymous()
           .AddEndpointFilter<IngestAuthFilter>();
        return app;
    }

    private static async Task<IResult> IngestAsync(
        HttpContext ctx, FindingsDbContext db, AuditLog audit,
        Tamp.Findings.Application.Projects.ScoreSnapshotService snapshots, CancellationToken ct,
        string? client, string? project, string? version,
        string? commitSha = null, string? branch = null, string? buildId = null,
        string? pullRequestRef = null, string? flavor = null, string? ciRunUrl = null)
    {
        if (string.IsNullOrWhiteSpace(client)) return Results.BadRequest("client required (query string)");
        if (string.IsNullOrWhiteSpace(project)) return Results.BadRequest("project required (query string)");
        if (string.IsNullOrWhiteSpace(version)) return Results.BadRequest("version required (query string)");
        // TFND-297: checked before anything is read or stored, so a refused URL stores nothing.
        // TFND-307: plain http only to an enabled registered source host's origin.
        if (await CiRunUrlValidator.ValidateAsync(ciRunUrl, db, ct) is { } urlErr) return Results.BadRequest(urlErr);

        string text;
        try { text = await ReadBodyAsync(ctx.Request.Body, ct); }
        catch (BodyTooLargeException) { return Results.Problem($"event stream exceeds the {BuildEventStreamParser.MaxBytes}-byte limit", statusCode: StatusCodes.Status413PayloadTooLarge); }

        BuildEventStreamParser.Result parsed;
        try { parsed = BuildEventStreamParser.Parse(text); }
        catch (BuildEventStreamParser.MalformedException ex) { return Results.BadRequest($"malformed event stream: {ex.Message}"); }
        if (parsed.Runs.Count == 0) return Results.BadRequest("empty event stream: no events to record");

        var token = IngestAuthFilter.CurrentToken(ctx);
        var (_, proj, scopeErr) = await IngestScopeGuard.ResolveAndGuardAsync(db, token, client, project, ct);
        if (scopeErr is not null) return scopeErr;
        var build = await BuildResolver.GetOrCreateAsync(db, proj!.Id, flavor, version!,
            commitSha, branch, buildId, pullRequestRef, IngestKind.Evidence, ct);
        await db.SaveChangesAsync(ct);

        var recorded = new List<BuildRunRecorded>();
        foreach (var r in parsed.Runs)
        {
            var existing = await db.BuildRuns.Include(x => x.Targets)
                .FirstOrDefaultAsync(x => x.ComponentVersionId == build.Id && x.RunId == r.RunId, ct);
            var replaced = existing is not null;
            // A re-post of the same runId replaces the run WHOLESALE: every field, the targets and the
            // CiRunUrl (TFND-297) come from this upload alone and nothing is merged from the old row. So a
            // re-post carrying ciRunUrl sets it, and one without it clears it — the same as a field the new
            // stream no longer reports. The upload is the whole truth about the run, never a patch to it.
            if (existing is not null)
            {
                db.BuildRunTargets.RemoveRange(existing.Targets);
                db.BuildRuns.Remove(existing);
                await db.SaveChangesAsync(ct);
            }

            var run = new BuildRun
            {
                ComponentVersionId = build.Id,
                RunId = r.RunId,
                TampBuildId = r.BuildId,
                SchemaVersion = r.SchemaVersion,
                Status = r.Status,
                StartedAt = r.StartedAt,
                FinishedAt = r.FinishedAt,
                DurationMs = r.DurationMs,
                ExitCode = r.ExitCode,
                FirstFailedTarget = r.FirstFailedTarget,
                Reason = r.Reason,
                RequestedTargets = [.. r.RequestedTargets],
                CiRunUrl = ciRunUrl,
                TargetsTotal = r.TargetsTotal,
                Succeeded = r.Succeeded,
                Failed = r.Failed,
                Skipped = r.Skipped,
                NotRun = r.NotRun,
                Cancelled = r.Cancelled,
                Targets = r.Targets.Select(t => new BuildRunTarget
                {
                    Order = t.Order,
                    Name = t.Name,
                    Status = t.Status,
                    StartedAt = t.StartedAt,
                    DurationMs = t.DurationMs,
                    Reason = t.Reason,
                }).ToList(),
            };
            db.BuildRuns.Add(run);
            recorded.Add(new BuildRunRecorded(r.RunId, r.BuildId, r.Status, r.Targets.Count, r.DurationMs, replaced, ciRunUrl));
        }
        await db.SaveChangesAsync(ct);

        var summary = string.Join(", ", recorded.Select(r => $"{r.Status}{(r.Replaced ? " (replaced)" : "")}"));
        await IngestAudit.RecordAsync(audit, db, token, build.Id,
            $"build-run: {recorded.Count} run(s) [{summary}], {parsed.LinesRead} lines, {parsed.LinesIgnored} ignored — {project}@{version}", ct);
        await db.SaveChangesAsync(ct);

        // TFND-293: a run moves the buildRunSucceeded gate, so the frozen score/verdict for the
        // commit is refreshed and the hub is told a build changed — same hook as every ingest.
        await snapshots.RecordForBuildAsync(build.Id, ct);

        return Results.Ok(new BuildRunIngestResponse(build.Id, parsed.LinesRead, parsed.LinesIgnored, recorded, ResolvedBuild.From(build)));
    }

    private sealed class BodyTooLargeException : Exception;

    private static async Task<string> ReadBodyAsync(Stream body, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > BuildEventStreamParser.MaxBytes) throw new BodyTooLargeException();
            buffer.Write(chunk, 0, read);
        }
        return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false)
            .GetString(buffer.GetBuffer(), 0, (int)buffer.Length).TrimStart('﻿');
    }
}
