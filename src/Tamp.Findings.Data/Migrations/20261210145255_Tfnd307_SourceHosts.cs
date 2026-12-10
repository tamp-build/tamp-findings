using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <summary>
    /// TFND-307 (ADR 0020): the source-host registry, and every project's GitHub repository moved onto it.
    ///
    /// Data, not just schema: every non-null Projects.GitHubRepository ("owner/name") becomes host
    /// github.com — seeded here with a fixed id, because the projects must point at it before any
    /// startup code runs — plus the same path, in the column renamed to RepoPath. Nothing is rewritten,
    /// so github.com links come out byte-identical. Down reverses it, and drops any repository on a
    /// host other than github.com: the old column could only ever mean GitHub.
    ///
    /// Covered by SourceHostMigrationTests (migrates a scratch database down and up around real rows).
    /// </summary>
    public partial class Tfnd307_SourceHosts : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "SourceHosts",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Kind = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    WebBaseUrl = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    IsBuiltIn = table.Column<bool>(type: "boolean", nullable: false),
                    RunnerRoots = table.Column<List<string>>(type: "text[]", nullable: false),
                    FileTemplate = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    CommitTemplate = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    CompareTemplate = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SourceHosts", x => x.Id);
                });

            // The built-in github.com host. Same id, roots and address as SourceHostService.SeedAsync.
            migrationBuilder.Sql(
                "INSERT INTO \"SourceHosts\" (\"Id\", \"Name\", \"Kind\", \"WebBaseUrl\", \"Enabled\", \"IsBuiltIn\", " +
                "\"RunnerRoots\", \"CreatedAt\", \"UpdatedAt\") VALUES " +
                "('6a1f0c9e-3b7d-4e52-9c1a-2f0e8d4b5a01', 'github.com', 'GitHub', 'https://github.com', true, true, " +
                "ARRAY['/home/runner/work/*/*/'], now(), now()) ON CONFLICT (\"Id\") DO NOTHING;");

            migrationBuilder.AddColumn<Guid>(
                name: "SourceHostId",
                table: "Projects",
                type: "uuid",
                nullable: true);

            // Every mapped project: github.com plus the path it already had, untouched.
            migrationBuilder.RenameColumn(
                name: "GitHubRepository",
                table: "Projects",
                newName: "RepoPath");

            migrationBuilder.Sql(
                "UPDATE \"Projects\" SET \"SourceHostId\" = '6a1f0c9e-3b7d-4e52-9c1a-2f0e8d4b5a01' " +
                "WHERE \"RepoPath\" IS NOT NULL;");

            migrationBuilder.CreateIndex(
                name: "IX_Projects_SourceHostId",
                table: "Projects",
                column: "SourceHostId");

            migrationBuilder.CreateIndex(
                name: "IX_SourceHosts_Name",
                table: "SourceHosts",
                column: "Name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_SourceHosts_WebBaseUrl",
                table: "SourceHosts",
                column: "WebBaseUrl",
                unique: true);

            migrationBuilder.AddForeignKey(
                name: "FK_Projects_SourceHosts_SourceHostId",
                table: "Projects",
                column: "SourceHostId",
                principalTable: "SourceHosts",
                principalColumn: "Id",
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // The old column meant "owner/name on GitHub" and nothing else: a repository on any other
            // host cannot survive the downgrade without becoming a wrong github.com link.
            migrationBuilder.Sql(
                "UPDATE \"Projects\" SET \"RepoPath\" = NULL " +
                "WHERE \"SourceHostId\" IS DISTINCT FROM '6a1f0c9e-3b7d-4e52-9c1a-2f0e8d4b5a01';");

            migrationBuilder.DropForeignKey(
                name: "FK_Projects_SourceHosts_SourceHostId",
                table: "Projects");

            migrationBuilder.DropTable(
                name: "SourceHosts");

            migrationBuilder.DropIndex(
                name: "IX_Projects_SourceHostId",
                table: "Projects");

            migrationBuilder.DropColumn(
                name: "SourceHostId",
                table: "Projects");

            migrationBuilder.RenameColumn(
                name: "RepoPath",
                table: "Projects",
                newName: "GitHubRepository");
        }
    }
}
