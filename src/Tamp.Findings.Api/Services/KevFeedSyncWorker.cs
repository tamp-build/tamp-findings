using Tamp.Findings.Application.Feeds;

namespace Tamp.Findings.Api.Services;

// Daily refresh + startup sync of the CISA KEV catalog (TFND-26). Hosted in DI as a singleton-ish
// BackgroundService — each tick creates its own scope so we can use the scoped FindingsDbContext +
// KevFeedSyncService, which lives in Application since TFND-310 (the admin's offline import shares it).
//
// TFND-310: when the feed is turned off or has no URL (offline import only) the worker does not run at
// all — an air-gapped instance makes no outbound call, not one failed call a day.
public sealed class KevFeedSyncWorker(
    IServiceProvider sp,
    FeedOptions options,
    ILogger<KevFeedSyncWorker> log) : BackgroundService
{
    private static readonly TimeSpan SyncInterval = TimeSpan.FromHours(24);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Kev.Enabled || string.IsNullOrWhiteSpace(options.Kev.Url))
        {
            log.LogInformation("KEV feed sync is off ({Why}); the catalog changes only by an admin's import.",
                options.Kev.Enabled ? "no Feeds:Kev:Url" : "Feeds:Kev:Enabled is false");
            return;
        }

        // Slight stagger so we don't fight migration on first boot.
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = sp.CreateScope();
                var svc = scope.ServiceProvider.GetRequiredService<KevFeedSyncService>();
                await svc.SyncAsync(stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                log.LogError(ex, "KEV sync worker tick threw");
            }
            try { await Task.Delay(SyncInterval, stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }
}
