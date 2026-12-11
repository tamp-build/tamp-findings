using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// TFND-319: no timed background writer runs in an integration test host.
///
/// SuppressionExpiryWorker used to sweep inside every test host 15 s after it started and race the
/// tests' own sweeps over the shared database. DatabaseFixture now removes the timed workers'
/// registrations. These pin that it does, for derived hosts too, and that a worker added to Program
/// later has to be put on one list or the other rather than silently joining the race.
/// </summary>
[Collection(DatabaseCollection.Name)]
public class HostedServiceIsolationTests
{
    private readonly DatabaseFixture _fx;
    public HostedServiceIsolationTests(DatabaseFixture fx) => _fx = fx;

    [SkippableFact]
    public void Every_hosted_service_Program_registers_is_classified_for_the_test_host()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        Assert.NotEmpty(_fx.RegisteredHostedServices);

        var unclassified = _fx.RegisteredHostedServices
            .Where(t => !DatabaseFixture.TimedWorkersRemoved.Contains(t) && !DatabaseFixture.HostedServicesKept.Contains(t))
            .Select(t => t.FullName)
            .ToList();
        Assert.True(unclassified.Count == 0,
            "Program registers hosted service(s) the integration test host has no decision for: "
            + string.Join(", ", unclassified) + ". If it runs on a timer and writes to the database, add it to "
            + "DatabaseFixture.TimedWorkersRemoved and drive its service from the tests; otherwise add it to "
            + "HostedServicesKept with the reason it is safe in a shared test database.");

        Assert.Empty(DatabaseFixture.TimedWorkersRemoved.Intersect(DatabaseFixture.HostedServicesKept));
        // Each list names only what Program really registers, so neither rots into a list of nothing.
        Assert.Empty(DatabaseFixture.TimedWorkersRemoved.Concat(DatabaseFixture.HostedServicesKept)
            .Except(_fx.RegisteredHostedServices));
    }

    [SkippableFact]
    public async Task Neither_the_fixture_host_nor_a_derived_host_runs_a_timed_worker()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        AssertIsolated(_fx.Factory!.Services);

        // A host built with WithWebHostBuilder starts its own hosted services, which is how the
        // worker reached tests that never used the fixture's host directly.
        await using var derived = _fx.Factory.WithWebHostBuilder(_ => { });
        AssertIsolated(derived.Services);
    }

    private static void AssertIsolated(IServiceProvider services)
    {
        var running = services.GetServices<IHostedService>().Select(s => s.GetType()).ToHashSet();
        Assert.Empty(running.Intersect(DatabaseFixture.TimedWorkersRemoved));
        Assert.Superset(DatabaseFixture.HostedServicesKept.ToHashSet(), running);
    }
}
