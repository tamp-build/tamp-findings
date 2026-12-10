using Tamp.Findings.Application.Feeds;

namespace Tamp.Findings.Api.Services;

// Daily refresh + startup sync of the OSV malicious-package corpus (TFND-211). The service lives in
// Application since TFND-310 (the admin's offline import shares it). When the feed is turned off or has
// no URL (offline import only) the worker does not run at all, so an air-gapped instance makes no
// outbound call.
public sealed class MaliciousPackageFeedSyncWorker(
    IServiceProvider sp,
    FeedOptions options,
    ILogger<MaliciousPackageFeedSyncWorker> log) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromHours(24);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = options.MaliciousPackages;
        if (!o.Enabled || string.IsNullOrWhiteSpace(o.BaseUrl))
        {
            log.LogInformation("Malicious-package feed sync is off ({Why}); the list changes only by an admin's import.",
                o.Enabled ? "no Feeds:MaliciousPackages:BaseUrl" : "Feeds:MaliciousPackages:Enabled is false");
            return;
        }

        await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);   // let migration + KEV go first
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = sp.CreateScope();
                await scope.ServiceProvider.GetRequiredService<MaliciousPackageFeedSyncService>().SyncAsync(stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                log.LogError(ex, "malicious-package sync worker tick threw");
            }
            try { await Task.Delay(Interval, stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }
}
