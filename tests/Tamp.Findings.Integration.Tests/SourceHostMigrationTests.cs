using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;

namespace Tamp.Findings.Integration.Tests;

// TFND-307: the migration that moves Project.GitHubRepository onto the source-host registry, run
// against real rows. Every project that had a GitHub repository must come out mapped to the
// built-in github.com host with the very same owner/name — that is what keeps every github.com link
// byte-identical — and a project with none must stay unmapped. Down must give the column back.
//
// It needs a database at the migration BEFORE this one, so it uses its own scratch database rather
// than the shared one (which is always at the latest migration), and drops it afterwards.
public class SourceHostMigrationTests
{
    private const string Before = "20261209235151_Tfnd304_ProjectStatuses";
    private const string This = "20261210145255_Tfnd307_SourceHosts";

    private static string? BaseConnection => Environment.GetEnvironmentVariable(DatabaseFixture.ConnectionEnvVar);

    [SkippableFact]
    public async Task Every_github_repository_maps_to_github_com_and_down_restores_it()
    {
        Skip.If(BaseConnection is null, DatabaseFixture.SkipReason);
        var conn = new NpgsqlConnectionStringBuilder(BaseConnection)
        {
            Database = $"tfnd307_mig_{Guid.NewGuid():N}"[..30],
            Pooling = false,
        }.ConnectionString;

        try
        {
            await using var db = new FindingsDbContext(new DbContextOptionsBuilder<FindingsDbContext>().UseNpgsql(conn).Options);
            var migrator = db.GetService<IMigrator>();
            await migrator.MigrateAsync(Before);

            var client = Guid.NewGuid();
            var (mapped, unmapped) = (Guid.NewGuid(), Guid.NewGuid());
            await db.Database.ExecuteSqlRawAsync(
                """INSERT INTO "Clients" ("Id", "Name", "CreatedAt") VALUES ({0}, 'c', now())""", client);
            await db.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO "Projects" ("Id", "ClientId", "Name", "CreatedAt", "PublicReportEnabled", "GitHubRepository")
                VALUES ({0}, {2}, 'tamp-findings', now(), false, 'tamp-build/tamp-findings'),
                       ({1}, {2}, 'no-repo', now(), false, NULL)
                """, mapped, unmapped, client);

            await migrator.MigrateAsync(This);

            var rows = await db.Database.SqlQueryRaw<Row>(
                """SELECT "Id", "SourceHostId", "RepoPath" FROM "Projects" ORDER BY "Name" """).ToListAsync();
            Assert.Equal(
                [new Row(unmapped, null, null), new Row(mapped, SourceHost.GitHubComId, "tamp-build/tamp-findings")],
                rows);
            var host = await db.Database.SqlQueryRaw<HostRow>(
                """SELECT "Name", "Kind", "WebBaseUrl", "IsBuiltIn", "Enabled" FROM "SourceHosts" """).SingleAsync();
            Assert.Equal(new HostRow("github.com", "GitHub", "https://github.com", true, true), host);
            Assert.Equal(["/home/runner/work/*/*/"], await db.Database.SqlQueryRaw<string>(
                """SELECT unnest("RunnerRoots") AS "Value" FROM "SourceHosts" """).ToListAsync());

            // A project on another host cannot be expressed as a GitHub repository; down drops it
            // rather than pretending it lives on github.com.
            var other = Guid.NewGuid();
            await db.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO "SourceHosts" ("Id", "Name", "Kind", "WebBaseUrl", "Enabled", "IsBuiltIn", "RunnerRoots", "CreatedAt", "UpdatedAt")
                VALUES ({0}, 'lab', 'Forgejo', 'http://git.home.local', true, false, ARRAY[]::text[], now(), now())
                """, other);
            await db.Database.ExecuteSqlRawAsync(
                """UPDATE "Projects" SET "SourceHostId" = {0}, "RepoPath" = 'pp/server' WHERE "Id" = {1}""", other, unmapped);

            await migrator.MigrateAsync(Before);

            var restored = await db.Database.SqlQueryRaw<Legacy>(
                """SELECT "Id", "GitHubRepository" FROM "Projects" ORDER BY "Name" """).ToListAsync();
            Assert.Equal([new Legacy(unmapped, null), new Legacy(mapped, "tamp-build/tamp-findings")], restored);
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

    private sealed record Row(Guid Id, Guid? SourceHostId, string? RepoPath);
    private sealed record HostRow(string Name, string Kind, string WebBaseUrl, bool IsBuiltIn, bool Enabled);
    private sealed record Legacy(Guid Id, string? GitHubRepository);
}
