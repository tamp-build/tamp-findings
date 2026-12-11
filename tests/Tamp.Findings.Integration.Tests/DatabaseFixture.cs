using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tamp.Findings.Data;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// A host backed by a REAL Postgres.
///
/// Everything else in this repo is tested without a database, which leaves one
/// gap that kept recurring: the query layer. The project hub, scope inheritance
/// and suppression authoring were all verified by hand against a seeded
/// database and asserted only at the contract level, so a broken join or a
/// wrong slug comparison would have shipped green.
///
/// Opt-in by design. Set TAMP_FINDINGS_TEST_DB and these run; leave it unset
/// and they skip. That keeps `dotnet test` working on a machine with no Docker
/// while letting CI — which has one — run the real thing.
/// </summary>
public sealed class DatabaseFixture : IAsyncLifetime
{
    public const string ConnectionEnvVar = "TAMP_FINDINGS_TEST_DB";

    /// <summary>
    /// The reason every database-gated test gives when it skips. A skip with no
    /// reason is recorded as "Exception of type 'Xunit.SkipException' was thrown",
    /// which told nobody why 800 tests did not run (TFND-273).
    /// </summary>
    public const string SkipReason = ConnectionEnvVar + " not set";

    public string? ConnectionString { get; private set; }
    public WebApplicationFactory<Program>? Factory { get; private set; }

    /// <summary>
    /// True when a database is configured. Every test checks this and returns
    /// early rather than failing — a skipped test on a laptop is fine; a
    /// failing one people learn to ignore is not.
    /// </summary>
    public bool Available => ConnectionString is not null;

    public Task InitializeAsync()
    {
        var baseConn = Environment.GetEnvironmentVariable(ConnectionEnvVar);
        if (baseConn is null) return Task.CompletedTask;

        // Own database, not the one Api.Tests uses (TFND-173).
        //
        // CI runs the whole solution in a single `dotnet test`, so this assembly
        // and Tamp.Findings.Api.Tests execute in parallel — and BOTH used to
        // Migrate() the SAME `tamp_findings_test` database. Two concurrent
        // Database.Migrate() calls against one database race: one writes the
        // migration-history row while the other is mid-DDL, and a column gets
        // skipped. It surfaced intermittently as
        //   42703: column "ActorId" of relation "ComponentVersions" does not exist
        // (the TFND-165 migration), reddening CI at random.
        //
        // Give this assembly a private database. EF's Migrate() creates it if it
        // does not exist, so no CREATE DATABASE plumbing is needed — the two
        // assemblies simply never touch the same schema again.
        ConnectionString = WithDatabaseSuffix(baseConn, "_integration");

        // Migrate and empty BEFORE the host exists, using a standalone context.
        //
        // Order matters and got this wrong once. The host's startup seeds real reference
        // content — the shipped OSCAL control catalog, the frameworks, the EO mandate
        // corpus — and that seeding happens when the host is first constructed. Emptying
        // the database afterwards deleted all of it. Nothing failed at the time, because
        // no test then depended on seeded content, which made it a trap rather than a
        // bug: the first test to need the catalog found none. Emptying first means the
        // host seeds into a clean database and tests see a realistic instance.
        using (var standalone = new FindingsDbContext(
            new DbContextOptionsBuilder<FindingsDbContext>().UseNpgsql(ConnectionString).Options))
        {
            standalone.Database.Migrate();
            EmptyEveryTable(standalone);
        }

        Factory = new IntegrationFactory(ConnectionString);

        // Force host construction now, so a misconfigured connection string fails here
        // rather than inside the first test that touches it — and so the startup seeding
        // has run before any test reads it.
        using var scope = Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<FindingsDbContext>();
        SeedCurrentFeeds(scope.ServiceProvider, db);

        return Task.CompletedTask;
    }

    /// <summary>
    /// TFND-310: make this a NORMALLY SYNCING instance, as far as the gates can tell.
    ///
    /// The kevExposure and unauthorizedComponent gates only pass when their feed is current, and in
    /// this host the feeds never sync — their URLs are blanked (below) so no test run downloads the
    /// real KEV catalog or a 200 MB npm archive, which they used to, into a shared database, making
    /// the KEV table whatever cisa.gov said that day. So record one successful update of each, the
    /// way a real sync does: a KEV row (the feed's state is its newest LastSyncedAt; the id is not a
    /// CVE, so it matches nothing) and a feed.synced audit entry per malicious-package ecosystem.
    /// Tests of the not-current paths use a host of their own with the feed turned off, or the pure
    /// rule in FeedStatusService.Evaluate.
    /// </summary>
    private static void SeedCurrentFeeds(IServiceProvider sp, FindingsDbContext db)
    {
        db.KevAdvisories.Add(new Tamp.Findings.Domain.Entities.KevAdvisory { CveId = FixtureKevId, Product = "fixture" });
        var audit = sp.GetRequiredService<Tamp.Findings.Application.Auditing.AuditLog>();
        foreach (var eco in Tamp.Findings.Application.Feeds.FeedKeys.MaliciousEcosystems)
            audit.RecordSystem(Tamp.Findings.Application.Feeds.FeedAudit.Synced, Tamp.Findings.Domain.Values.AuditClass.Other,
                subjectKind: Tamp.Findings.Application.Feeds.FeedAudit.Subject(Tamp.Findings.Application.Feeds.FeedKeys.MaliciousPackages, eco),
                detail: "integration fixture: a normally syncing instance");
        db.SaveChanges();
    }

    /// <summary>The KEV row <see cref="SeedCurrentFeeds"/> writes. Not a CVE id, so it never matches a finding.</summary>
    public const string FixtureKevId = "TAMP-FIXTURE-KEV";

    /// <summary>
    /// Empty the database once per assembly run, after migrating.
    ///
    /// Nothing used to clean up, so locally this database only ever grew: a developer
    /// machine reached 14,847 projects and 12,199 clients accumulated over repeated
    /// runs. CI never noticed, because its Postgres is a fresh service container every
    /// time — which is exactly what made the symptoms look environmental.
    ///
    /// They were not. Any test that renders or queries something INSTANCE-WIDE scales
    /// with that junk: an instance admin's portfolio loads every project there is. So
    /// those tests got slower on every run until they timed out. That is the real story
    /// behind PageARenderSweepTests.Admin_renders_every_group_a_route failing locally at
    /// ~1m42s with a client abort while passing in CI, and it is why a component test
    /// that renders Portfolio as an admin could not finish inside 90 seconds.
    ///
    /// Truncating is safe because nothing a migration seeds is lost: there is not one HasData
    /// call in the model, and the one row a migration inserts — the built-in github.com source
    /// host (TFND-307) — is also re-seeded by the host's startup, which runs after this. Every
    /// test builds the rest of the world it needs. Doing it once at
    /// assembly init rather than per test is what keeps the parallel collections
    /// working: they share this fixture, and a per-test wipe would delete a concurrent
    /// test's rows out from under it.
    /// </summary>
    private static void EmptyEveryTable(FindingsDbContext db) =>
        db.Database.ExecuteSqlRaw(
            "DO $$ DECLARE t text; BEGIN " +
            "  FOR t IN SELECT tablename FROM pg_tables " +
            "           WHERE schemaname = 'public' AND tablename <> '__EFMigrationsHistory' " +
            "  LOOP EXECUTE format('TRUNCATE TABLE %I CASCADE', t); END LOOP; " +
            "END $$;");

    // Rewrite the Database= key on a connection string, provider-agnostically.
    // DbConnectionStringBuilder parses the standard key/value form and indexes
    // keys case-insensitively, so it finds Database / Db regardless of casing.
    private static string WithDatabaseSuffix(string connectionString, string suffix)
    {
        var b = new System.Data.Common.DbConnectionStringBuilder { ConnectionString = connectionString };
        var key = b.ContainsKey("Database") ? "Database" : (b.ContainsKey("Db") ? "Db" : "Database");
        var current = b.TryGetValue(key, out var v) ? v?.ToString() : null;
        b[key] = (string.IsNullOrWhiteSpace(current) ? "tamp_findings_test" : current) + suffix;
        return b.ConnectionString;
    }

    public Task DisposeAsync()
    {
        Factory?.Dispose();
        return Task.CompletedTask;
    }

    public IServiceScope Scope() => Factory!.Services.CreateScope();

    public FindingsDbContext Db(IServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<FindingsDbContext>();

    /// <summary>
    /// TFND-319: the hosted workers that run ON A TIMER and write to the database by themselves. None
    /// of them runs in an integration test host — <see cref="IntegrationFactory"/> removes their
    /// registrations — and the tests that need one of their passes drive its service directly
    /// (SuppressionExpiryService.SweepAsync, PoamReminderService, RetentionService,
    /// ProjectStatusSweeper), at a moment and an as-of the test chooses.
    ///
    /// Why: every test in this assembly shares one database, and Program registers these as hosted
    /// services, so they ran inside the fixture's host AND inside every host a test derives from it
    /// with WithWebHostBuilder (each derived host starts its own copy). SuppressionExpiryWorker
    /// sweeps 15 s after a host starts; a tick that landed mid-test reopened a Suppressed row the
    /// test had just seeded, or overlapped the test's own sweep so that both reopened the same row
    /// and both audited it — <c>Assert.Single</c> saw two <c>finding.suppression_expired</c> entries
    /// (#190), and A_suppression_lapsing_re_derives_the_status found its row already reopened (#188).
    /// Each test then had to armour its seed against a writer it did not start (#189). Removing the
    /// workers here, in the one place every test host is built, ends that class rather than patching
    /// it test by test.
    ///
    /// Removing the REGISTRATION, not a config switch the worker reads: this list exists only in the
    /// test assembly, so nothing a deployment sets can turn a production sweep off by accident.
    /// </summary>
    public static readonly IReadOnlySet<Type> TimedWorkersRemoved = new HashSet<Type>
    {
        typeof(Tamp.Findings.Api.Services.SuppressionExpiryWorker),   // 15 s after start, then hourly
        typeof(Tamp.Findings.Api.Services.PoamReminderWorker),        // 20 s after start, then daily
        typeof(Tamp.Findings.Api.Services.RetentionWorker),           // daily; destructive
        // TFND-304. Was off here by its ProjectStatus:Refresh:Enabled switch; now off the same way
        // as the rest. The switch stays for operators.
        typeof(Tamp.Findings.Api.Services.ProjectStatusRefreshWorker),
    };

    /// <summary>
    /// TFND-319: the hosted services that DO run in the test host, and why each is safe there.
    /// <see cref="HostedServiceIsolationTests"/> fails when Program registers a hosted service that is
    /// in neither list, so whoever adds the next worker decides which it is.
    /// </summary>
    public static readonly IReadOnlySet<Type> HostedServicesKept = new HashSet<Type>
    {
        // Not timed: it drains a queue that only an ingest fills, so it acts on the test's own
        // ingests, when the test makes them.
        typeof(Tamp.Findings.Api.Services.CheckPublishWorker),
        // Startup only: registers the database-configured sign-in schemes. Auth tests need it.
        typeof(Tamp.Findings.Api.Authentication.IdentityProviderStartup),
        // Timed, but inert here: the fixture blanks both feed URLs (offline mode), so they return
        // before their first tick. Kept registered because FeedAirGapIntegrationTests resolves
        // KevFeedSyncWorker from a derived host to prove the off switch makes no outbound call.
        typeof(Tamp.Findings.Api.Services.KevFeedSyncWorker),
        typeof(Tamp.Findings.Api.Services.MaliciousPackageFeedSyncWorker),
    };

    /// <summary>Every Tamp hosted service Program registered, before the factory removed any (for the guard test).</summary>
    public IReadOnlyList<Type> RegisteredHostedServices => (Factory as IntegrationFactory)?.Registered ?? [];

    private sealed class IntegrationFactory(string connectionString) : WebApplicationFactory<Program>
    {
        private readonly Lock _gate = new();
        private Type[] _registered = [];

        // Hosts derived with WithWebHostBuilder build on other threads and record here too; every
        // build sees the same Program, so the last one written is as good as the first.
        public IReadOnlyList<Type> Registered { get { lock (_gate) return _registered; } }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            // HOST-LOCAL, not a process-global env var — a global set races the
            // other test hosts booting in parallel (TFND-173). Migration is left
            // ON (no skip-migrate setting): the app migrates this assembly's own
            // isolated database on startup, the same path a real deployment
            // takes, so a broken migration fails the suite rather than only
            // failing production.
            builder.UseSetting("ConnectionStrings:Findings", connectionString);
            // TFND-319: no timed background writers in a test host (see TimedWorkersRemoved).
            // ConfigureTestServices runs after Program's registrations, and a host derived with
            // WithWebHostBuilder runs this method too, so the removal reaches every test host.
            builder.ConfigureTestServices(services =>
            {
                var hosted = services.Where(d => d.ServiceType == typeof(IHostedService)).ToList();
                var ours = hosted
                    .Select(d => d.ImplementationType)
                    .OfType<Type>()
                    .Where(t => t.Assembly.GetName().Name!.StartsWith("Tamp.", StringComparison.Ordinal))
                    .ToArray();
                lock (_gate) _registered = ours;
                foreach (var d in hosted.Where(d => d.ImplementationType is { } t && TimedWorkersRemoved.Contains(t)))
                    services.Remove(d);
            });
            // TFND-310: offline mode for both advisory feeds — enabled, no URL, so the sync workers do
            // not run and nothing here reaches the internet. SeedCurrentFeeds stands in for a sync.
            builder.UseSetting("Feeds:Kev:Url", "");
            builder.UseSetting("Feeds:MaliciousPackages:BaseUrl", "");
        }
    }
}

[CollectionDefinition(Name)]
public sealed class DatabaseCollection : ICollectionFixture<DatabaseFixture>
{
    public const string Name = "database";
}
