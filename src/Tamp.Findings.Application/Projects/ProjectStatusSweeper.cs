using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tamp.Findings.Data;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// Re-derives stored project statuses in bulk (TFND-304): the scheduled full sweep that catches
/// verdicts which move with the clock alone, and the queued refreshes writers hand off when their
/// change reaches many projects.
///
/// Each project gets its own DI scope, and so its own DbContext: one project failing — or one
/// poisoned context — must not stop the rest, and a sweep over the estate must not accumulate a
/// change tracker the size of it.
///
/// Every refresh here also fills the project's 90-day trend from the snapshot table
/// (<see cref="ProjectTrendQuery"/>'s bounded backfill). The portfolio reads trends in one batched
/// query that never scores anything, so after a scoring-policy change — when no snapshot carries
/// the new policy's name yet — this is what gives the trend lines back.
///
/// SERIAL, on purpose, with an optional pause between projects. Evaluation is CPU-bound and the
/// API pod has one core: TFND-303 ran the portfolio's scoring eight-wide and made the page two to
/// three times SLOWER on the lab. This runs beside live requests, so it takes one project at a
/// time and, with a pause, leaves most of the core to them.
///
/// A full sweep takes the projects with no current row first — no row at all, then a row whose
/// configuration fingerprint is out of date — so after a deploy (the startup sweep) or an
/// estate-wide edit, the rows the portfolio cannot serve are the first ones filled.
/// </summary>
public sealed class ProjectStatusSweeper(IServiceScopeFactory scopes, ILogger<ProjectStatusSweeper> log)
{
    public async Task<ProjectStatusSweepResult> RunAsync(
        ProjectStatusRefreshRequest request, CancellationToken ct = default, TimeSpan pause = default)
    {
        if (request.IsEmpty) return new(0, 0);

        IReadOnlyList<Guid> ids;
        await using (var scope = scopes.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
            var clients = request.Clients.ToArray();
            ids = request.All
                ? await NeediestFirstAsync(scope.ServiceProvider, db, ct)
                : (await db.Projects.AsNoTracking()
                        .Where(p => clients.Contains(p.ClientId))
                        .Select(p => p.Id).ToListAsync(ct))
                    .Concat(request.Projects).Distinct().ToList();
        }

        int refreshed = 0, failed = 0;
        foreach (var id in ids)
        {
            ct.ThrowIfCancellationRequested();
            if (pause > TimeSpan.Zero && refreshed + failed > 0) await Task.Delay(pause, ct);
            try
            {
                await using var scope = scopes.CreateAsyncScope();
                var row = await scope.ServiceProvider.GetRequiredService<ProjectStatusService>().RefreshAsync(id, ct);
                if (row is { Verdict: not Tamp.Findings.Domain.Entities.ProjectStatusVerdict.NoBuilds, PolicyName.Length: > 0 })
                    await scope.ServiceProvider.GetRequiredService<ProjectTrendQuery>()
                        .LoadAsync(id, coverage: false, policyName: row.PolicyName, ct: ct);
                refreshed++;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                failed++;
                log.LogWarning(ex, "Project status refresh failed for {ProjectId}.", id);
            }
        }

        return new(refreshed, failed);
    }

    /// <summary>Every project: missing rows, then stale rows, then the rest.</summary>
    private static async Task<IReadOnlyList<Guid>> NeediestFirstAsync(
        IServiceProvider sp, FindingsDbContext db, CancellationToken ct)
    {
        var all = await db.Projects.AsNoTracking().OrderBy(p => p.Id).Select(p => p.Id).ToArrayAsync(ct);
        var stored = await db.ProjectStatuses.AsNoTracking()
            .ToDictionaryAsync(s => s.ProjectId, s => s.InputsFingerprint, ct);
        var current = await sp.GetRequiredService<ProjectStatusFingerprints>().ForProjectsAsync(all, ct);
        return all
            .OrderBy(id => !stored.TryGetValue(id, out var fp) ? 0
                : fp.Length == 0 || current.GetValueOrDefault(id) != fp ? 1
                : 2)
            .ToArray();
    }
}

public sealed record ProjectStatusSweepResult(int Refreshed, int Failed);
