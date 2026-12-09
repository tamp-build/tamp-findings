using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Api.Authentication;
using Tamp.Findings.Api.Contracts;
using Tamp.Findings.Api.Ingest;
using Tamp.Findings.Application.Retention;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;

using Tamp.Findings.Application.Auditing;

namespace Tamp.Findings.Api.Endpoints;

public static class ScanRunIngestEndpoints
{
    public static IEndpointRouteBuilder MapScanRunIngest(this IEndpointRouteBuilder app)
    {
        app.MapPost("/ingest/scan-runs", IngestAsync)
           .WithName("IngestScanRuns")
           .WithIngestContract<ScanRunIngestResponse>(
               "Receipts that a scanner ran against a build, one per (build, scanner). A scanner without a receipt is treated as 'never ran' on the dashboard, so emit one even when the scan ran clean. The receipt is replaced on re-ingest, but every post is also kept as its own scan run (rescan history), optionally with the scanner's raw output (rawOutputBase64 + rawFormat, e.g. osv-json) as its receipt. Requires Authorization: Bearer cli_… or prj_… ingest token.", replaceOnIngest: true)
           .AllowAnonymous()
           .AddEndpointFilter<IngestAuthFilter>();
        return app;
    }

    private static async Task<IResult> IngestAsync(ScanRunIngestRequest req, HttpContext ctx, FindingsDbContext db, AuditLog audit, Tamp.Findings.Application.Projects.ScoreSnapshotService snapshots, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Client)) return Results.BadRequest("client required");
        if (string.IsNullOrWhiteSpace(req.Project)) return Results.BadRequest("project required");
        if (string.IsNullOrWhiteSpace(req.Version)) return Results.BadRequest("version required");

        var token = IngestAuthFilter.CurrentToken(ctx);
        var (resolved, scopeErr) = await ResolveCvAsync(db, token, req, ct);
        if (scopeErr is not null) return scopeErr;
        var version = resolved!;

        var upserted = 0;
        var runs = new List<ScanRunRecorded>();
        foreach (var r in req.Receipts ?? [])
        {
            // Local first: two receipts for one scanner in a single post must land on one row, not two Adds.
            var existing = db.ScanRunReceipts.Local.FirstOrDefault(x => x.ComponentVersionId == version.Id && x.Scanner == r.Scanner)
                ?? await db.ScanRunReceipts.FirstOrDefaultAsync(x => x.ComponentVersionId == version.Id && x.Scanner == r.Scanner, ct);
            if (existing is null)
            {
                existing = new ScanRunReceipt { ComponentVersionId = version.Id, Scanner = r.Scanner };
                db.ScanRunReceipts.Add(existing);
            }
            existing.Status = r.Status;
            existing.StartedAt = r.StartedAt;
            existing.CompletedAt = r.CompletedAt;
            existing.FindingsCount = r.FindingsCount;
            existing.ToolName = r.ToolName;
            existing.ToolVersion = r.ToolVersion;
            existing.Notes = r.Notes;
            existing.GateStatus = r.GateStatus;
            existing.GateDetails = r.GateDetails;
            existing.IngestedAt = DateTimeOffset.UtcNow;

            // TFND-272: the receipt is replaced, the run is kept — every rescan is its own record.
            var (run, outcome) = await ScanRunRecorder.RecordAsync(db, version.Id, r, ct);
            existing.LatestRunId = run.Id;
            runs.Add(outcome);
            upserted++;
        }
        await db.SaveChangesAsync(ct);

        foreach (var scanner in runs.Where(o => o.RawOutput is "stored" or "shared").Select(o => o.Scanner).Distinct())
            await ScanRunRetention.PruneRawOutputAsync(db, version.Id, scanner, ct);

        await IngestAudit.RecordAsync(audit, db, token, version.Id,
            $"scan-runs: {upserted} receipts — {req.Project}@{req.Version}", ct);
        await db.SaveChangesAsync(ct);

        await snapshots.RecordForBuildAsync(version.Id, ct);   // TFND-176: receipts move the missing-scanners score

        return Results.Ok(new ScanRunIngestResponse(version.Id, upserted, ResolvedBuild.From(version), runs));
    }

    private static async Task<(ComponentVersion? version, IResult? error)> ResolveCvAsync(
        FindingsDbContext db, IngestToken? token, ScanRunIngestRequest req, CancellationToken ct)
    {
        var (_, project, scopeErr) = await IngestScopeGuard.ResolveAndGuardAsync(db, token, req.Client, req.Project, ct);
        if (scopeErr is not null) return (null, scopeErr);

        var version = await BuildResolver.GetOrCreateAsync(db, project!.Id, req.Flavor, req.Version,
            req.CommitSha, req.Branch, req.BuildId, req.PullRequestRef, IngestKind.Evidence, ct);

        // TFND-165: stamp the build with the actor that produced this ingest,
        // whether it was just created or already existed.
        version.ApplyActor(req.Actor);
        await db.SaveChangesAsync(ct);
        return (version, null);
    }
}
