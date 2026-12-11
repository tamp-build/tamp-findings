using Tamp.Findings.Application.Projects;

namespace Tamp.Findings.Api.Services;

/// <summary>
/// Keeps the stored project statuses current (TFND-304; ADR 0005 — a hosted worker, not a
/// workflow engine).
///
/// Two jobs:
/// <list type="bullet">
///   <item><b>The scheduled full sweep</b>, hourly by default and once a few seconds after
///   startup. The startup pass is also the BACKFILL: a migration cannot run the evaluation, and
///   a project with no row shows as pending on the portfolio until this reaches it (missing rows
///   go first).
///   Some verdicts change with the clock and nothing else — the SBOM-age gate, the POA&amp;M
///   past-due gate, the review window of the conformance gate — and no writer fires for "an hour
///   passed". The startup pass also re-derives every row under the code just deployed, so a
///   release that changes gate semantics does not serve the previous release's verdicts.</item>
///   <item><b>Queued refreshes</b> from writers whose change reaches many projects (a scoring
///   policy, a template, a licence resolution, a feed sync — see
///   <see cref="ProjectStatusService.EverythingChanged"/>). Drained a couple of seconds after
///   the first request so a burst coalesces into one pass.</item>
/// </list>
///
/// Configuration: <c>ProjectStatus:Refresh:Enabled</c> (default true; the integration test host
/// does not register this worker at all — TFND-319 removes every timed worker there — and drives
/// <see cref="ProjectStatusSweeper"/> directly, because a sweep over a shared test database racing
/// the tests' own writes is the flake class the other workers taught us) and
/// <c>ProjectStatus:Refresh:Interval</c> (a TimeSpan, default 01:00:00),
/// <c>ProjectStatus:Refresh:StartupDelay</c> (default 00:00:05) and
/// <c>ProjectStatus:Refresh:Pause</c> (between projects, default 00:00:00.100).
///
/// One project at a time, never in parallel: the API pod has a single core and this shares it
/// with live requests (see <see cref="ProjectStatusSweeper"/>). With the default pause a ~50 ms
/// evaluation runs at most a third of the time, so a 70-project sweep is ~3.5 s of CPU spread
/// over ~10 s, not a 3.5 s stall.
/// </summary>
public sealed class ProjectStatusRefreshWorker(
    ProjectStatusSweeper sweeper,
    ProjectStatusRefreshQueue queue,
    IConfiguration config,
    ILogger<ProjectStatusRefreshWorker> log) : BackgroundService
{
    public static readonly TimeSpan DefaultInterval = TimeSpan.FromHours(1);
    public static readonly TimeSpan DefaultStartupDelay = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan DefaultPause = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan Coalesce = TimeSpan.FromSeconds(2);

    public static bool Enabled(IConfiguration config) => config.GetValue("ProjectStatus:Refresh:Enabled", true);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!Enabled(config)) return;
        var interval = config.GetValue("ProjectStatus:Refresh:Interval", DefaultInterval);
        if (interval <= TimeSpan.Zero) interval = DefaultInterval;
        var pause = config.GetValue("ProjectStatus:Refresh:Pause", DefaultPause);
        if (pause < TimeSpan.Zero) pause = TimeSpan.Zero;
        var startupDelay = config.GetValue("ProjectStatus:Refresh:StartupDelay", DefaultStartupDelay);

        // Soon after startup — this pass is the backfill, and until it reaches a project with no
        // row the portfolio shows that project as pending. (The other startup sweeps that can move
        // a verdict, suppression expiry for one, re-derive the projects they touch themselves.)
        try { if (startupDelay > TimeSpan.Zero) await Task.Delay(startupDelay, stoppingToken); }
        catch (OperationCanceledException) { return; }

        var lastFull = DateTimeOffset.MinValue;
        while (!stoppingToken.IsCancellationRequested)
        {
            var request = ProjectStatusRefreshRequest.Everything;
            var dueIn = lastFull + interval - DateTimeOffset.UtcNow;
            if (dueIn > TimeSpan.Zero)
            {
                try
                {
                    if (await queue.WaitAsync(dueIn, stoppingToken))
                    {
                        await Task.Delay(Coalesce, stoppingToken);
                        request = queue.Drain();
                    }
                }
                catch (OperationCanceledException) { return; }
            }
            else
            {
                // The full sweep covers anything queued so far.
                queue.Drain();
            }

            try
            {
                var result = await sweeper.RunAsync(request, stoppingToken, pause);
                if (request.All) lastFull = DateTimeOffset.UtcNow;
                log.LogInformation("Project status refresh ({Kind}): {Refreshed} refreshed, {Failed} failed.",
                    request.All ? "full" : "queued", result.Refreshed, result.Failed);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                // One bad tick must not kill the worker, or every later verdict silently freezes
                // and the first symptom is a portfolio that says Clear about an expired SBOM.
                log.LogError(ex, "The project status refresh threw.");
                if (request.All) lastFull = DateTimeOffset.UtcNow;
            }
        }
    }
}
