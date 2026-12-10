using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using Tamp.Findings.Data;

namespace Tamp.Findings.Integration.Tests;

// TFND-309: the migration that adds the status-token column, run against real rows. Hosts of the four
// commit-status kinds registered under TFND-308 have no API address; they get the default
// SourceHostApi.DefaultFor derives. A hand-set address, a GitHub host's and a Generic host's are left
// alone. Down drops the column and nulls only the addresses that are still the default.
//
// Needs a database at the migration BEFORE this one, so it uses its own scratch database (the shared one
// is always at the latest migration) and drops it afterwards.
public class StatusTokenMigrationTests
{
    private const string Before = "20261210153323_Tfnd308_GitHubEnterprise";
    private const string This = "20261210160737_Tfnd309_StatusToken";

    private static string? BaseConnection => Environment.GetEnvironmentVariable(DatabaseFixture.ConnectionEnvVar);

    [SkippableFact]
    public async Task Status_kinds_get_their_default_api_address_and_down_puts_back_the_null()
    {
        Skip.If(BaseConnection is null, DatabaseFixture.SkipReason);
        var conn = new NpgsqlConnectionStringBuilder(BaseConnection)
        {
            Database = $"tfnd309_mig_{Guid.NewGuid():N}"[..30],
            Pooling = false,
        }.ConnectionString;

        try
        {
            await using var db = new FindingsDbContext(new DbContextOptionsBuilder<FindingsDbContext>().UseNpgsql(conn).Options);
            var migrator = db.GetService<IMigrator>();
            await migrator.MigrateAsync(Before);

            await db.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO "SourceHosts" ("Id", "Name", "Kind", "WebBaseUrl", "Enabled", "IsBuiltIn", "RunnerRoots", "CreatedAt", "UpdatedAt", "ApiBaseUrl", "StatusEnabled", "StatusName")
                VALUES (gen_random_uuid(), 'a-forgejo', 'Forgejo', 'http://git.home.local', true, false, ARRAY[]::text[], now(), now(), NULL, false, 'tamp.findings'),
                       (gen_random_uuid(), 'b-gitlab', 'GitLab', 'https://gitlab.corp.test/sub', true, false, ARRAY[]::text[], now(), now(), NULL, false, 'tamp.findings'),
                       (gen_random_uuid(), 'c-ado', 'AzureDevOps', 'https://ado.corp.test/tfs', true, false, ARRAY[]::text[], now(), now(), NULL, false, 'tamp.findings'),
                       (gen_random_uuid(), 'd-bitbucket', 'BitbucketDataCenter', 'https://bb.corp.test', true, false, ARRAY[]::text[], now(), now(), NULL, false, 'tamp.findings'),
                       (gen_random_uuid(), 'e-handset', 'Forgejo', 'https://f2.corp.test', true, false, ARRAY[]::text[], now(), now(), 'https://proxy.corp.test/f2/api/v1/', false, 'tamp.findings'),
                       (gen_random_uuid(), 'f-generic', 'Generic', 'https://cgit.corp.test', true, false, ARRAY[]::text[], now(), now(), NULL, false, 'tamp.findings')
                """);

            await migrator.MigrateAsync(This);

            var hosts = await db.Database.SqlQueryRaw<HostRow>(
                """SELECT "Name", "ApiBaseUrl", "StatusCredentialProtected" FROM "SourceHosts" WHERE "Name" <> 'github.com' ORDER BY "Name" """)
                .ToListAsync();
            Assert.Equal(
                [
                    new HostRow("a-forgejo", "http://git.home.local/api/v1/", null),
                    new HostRow("b-gitlab", "https://gitlab.corp.test/sub/api/v4/", null),
                    new HostRow("c-ado", "https://ado.corp.test/tfs/", null),
                    new HostRow("d-bitbucket", "https://bb.corp.test/rest/", null),
                    new HostRow("e-handset", "https://proxy.corp.test/f2/api/v1/", null),
                    new HostRow("f-generic", null, null),
                ],
                hosts);

            await migrator.MigrateAsync(Before);
            var down = await db.Database.SqlQueryRaw<DownRow>(
                """SELECT "Name", "ApiBaseUrl" FROM "SourceHosts" WHERE "Name" <> 'github.com' ORDER BY "Name" """).ToListAsync();
            Assert.Equal(
                [
                    new DownRow("a-forgejo", null), new DownRow("b-gitlab", null), new DownRow("c-ado", null),
                    new DownRow("d-bitbucket", null), new DownRow("e-handset", "https://proxy.corp.test/f2/api/v1/"),
                    new DownRow("f-generic", null),
                ],
                down);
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

    private sealed record HostRow(string Name, string? ApiBaseUrl, string? StatusCredentialProtected);
    private sealed record DownRow(string Name, string? ApiBaseUrl);
}
