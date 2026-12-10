using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Integration.Tests;

// TFND-308: the migration that moves the GitHub App from InstanceSettings onto the github.com source host,
// run against real rows. The instance's App id, private-key ciphertext, check name and switch must land on
// github.com verbatim — that is what keeps github.com checks identical — github.com gets api.github.com, an
// Enterprise Server already registered gets {web}/api/v3/, and every existing identity provider stays on
// github.com. Down must hand github.com's App back to the instance row.
//
// Needs a database at the migration BEFORE this one, so it uses its own scratch database (the shared one
// is always at the latest migration) and drops it afterwards.
public class GitHubEnterpriseMigrationTests
{
    private const string Before = "20261210145255_Tfnd307_SourceHosts";
    private const string This = "20261210153323_Tfnd308_GitHubEnterprise";

    private static string? BaseConnection => Environment.GetEnvironmentVariable(DatabaseFixture.ConnectionEnvVar);

    [SkippableFact]
    public async Task The_instance_github_app_moves_onto_github_com_and_down_restores_it()
    {
        Skip.If(BaseConnection is null, DatabaseFixture.SkipReason);
        var conn = new NpgsqlConnectionStringBuilder(BaseConnection)
        {
            Database = $"tfnd308_mig_{Guid.NewGuid():N}"[..30],
            Pooling = false,
        }.ConnectionString;

        try
        {
            await using var db = new FindingsDbContext(new DbContextOptionsBuilder<FindingsDbContext>().UseNpgsql(conn).Options);
            var migrator = db.GetService<IMigrator>();
            await migrator.MigrateAsync(Before);

            await db.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO "InstanceSettings" ("Id", "AgentPolicyAuthoring", "AllowedEmailDomains", "EnforceSeparationOfDuties",
                    "EnforcementLocked", "EnforcementMode", "ExpectedScanners", "GitHubAppId", "GitHubAppPrivateKeyProtected",
                    "GitHubCheckName", "GitHubChecksEnabled", "McpEnabled", "MfaRequiredRoles", "SessionLifetimeHours",
                    "StrictVisibility", "UpdatedAt", "InstanceUrl")
                VALUES ({0}, false, ARRAY[]::text[], false, false, 0, ARRAY[]::text[], '424242', 'CfDJ8-ciphertext',
                    'tamp-gate', true, false, ARRAY[]::text[], 168, false, now(), 'https://findings.example')
                """, InstanceSettings.SingletonId);
            var ghe = Guid.NewGuid();
            await db.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO "SourceHosts" ("Id", "Name", "Kind", "WebBaseUrl", "Enabled", "IsBuiltIn", "RunnerRoots", "CreatedAt", "UpdatedAt")
                VALUES ({0}, 'corp', 'GitHubEnterprise', 'https://ghe.corp.test', true, false, ARRAY[]::text[], now(), now()),
                       ({1}, 'lab', 'Forgejo', 'http://git.home.local', true, false, ARRAY[]::text[], now(), now())
                """, ghe, Guid.NewGuid());
            await db.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO "IdentityProviders" ("Id", "Kind", "Scheme", "DisplayName", "Enabled", "ClientId", "RequireMfa", "CreatedAt", "UpdatedAt", "Authority")
                VALUES ({0}, 0, 'gh', 'GitHub', true, 'cid', false, now(), now(), 'https://stale-oidc-issuer.test')
                """, Guid.NewGuid());

            await migrator.MigrateAsync(This);

            var hosts = await db.Database.SqlQueryRaw<HostRow>(
                """
                SELECT "Name", "ApiBaseUrl", "GitHubAppId", "GitHubAppPrivateKeyProtected", "StatusName", "StatusEnabled"
                FROM "SourceHosts" ORDER BY "Name"
                """).ToListAsync();
            Assert.Equal(
                [
                    new HostRow("corp", "https://ghe.corp.test/api/v3/", null, null, "tamp.findings", false),
                    new HostRow("github.com", "https://api.github.com/", "424242", "CfDJ8-ciphertext", "tamp-gate", true),
                    new HostRow("lab", null, null, null, "tamp.findings", false),
                ],
                hosts);
            // The instance keeps what is still instance-wide.
            Assert.Equal("https://findings.example", await db.Database.SqlQueryRaw<string>(
                """SELECT "InstanceUrl" AS "Value" FROM "InstanceSettings" """).SingleAsync());
            // A stale Authority on a GitHub provider is NOT read as an Enterprise address: it stays github.com.
            Assert.Null(await db.Database.SqlQueryRaw<string?>(
                """SELECT "GitHubBaseUrl" AS "Value" FROM "IdentityProviders" """).SingleAsync());

            // github.com's App goes back to the instance row on the way down.
            await db.Database.ExecuteSqlRawAsync(
                """UPDATE "SourceHosts" SET "StatusName" = 'renamed', "StatusEnabled" = false WHERE "Id" = {0}""", SourceHost.GitHubComId);
            await migrator.MigrateAsync(Before);

            var restored = await db.Database.SqlQueryRaw<Legacy>(
                """SELECT "GitHubAppId", "GitHubAppPrivateKeyProtected", "GitHubCheckName", "GitHubChecksEnabled" FROM "InstanceSettings" """).SingleAsync();
            Assert.Equal(new Legacy("424242", "CfDJ8-ciphertext", "renamed", false), restored);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            var admin = new NpgsqlConnectionStringBuilder(conn) { Database = "postgres" }.ConnectionString;
            await using var c = new NpgsqlConnection(admin);
            await c.OpenAsync();
            var name = new NpgsqlConnectionStringBuilder(conn).Database;
            await using var drop = new NpgsqlCommand($"""DROP DATABASE IF EXISTS "{name}" WITH (FORCE)""", c);
            await drop.ExecuteNonQueryAsync();
        }
    }

    private sealed record HostRow(string Name, string? ApiBaseUrl, string? GitHubAppId, string? GitHubAppPrivateKeyProtected, string StatusName, bool StatusEnabled);
    private sealed record Legacy(string? GitHubAppId, string? GitHubAppPrivateKeyProtected, string GitHubCheckName, bool GitHubChecksEnabled);
}
