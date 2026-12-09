using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <inheritdoc />
    public partial class KeepEveryScanRun : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "LatestRunId",
                table: "ScanRunReceipts",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "ScanRuns",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ComponentVersionId = table.Column<Guid>(type: "uuid", nullable: false),
                    Scanner = table.Column<int>(type: "integer", nullable: false),
                    Status = table.Column<int>(type: "integer", nullable: false),
                    StartedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CompletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    FindingsCount = table.Column<int>(type: "integer", nullable: false),
                    ToolName = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ToolVersion = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    Notes = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    GateStatus = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: true),
                    GateDetails = table.Column<string>(type: "character varying(4096)", maxLength: 4096, nullable: true),
                    ExitCode = table.Column<int>(type: "integer", nullable: true),
                    CommandLine = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    AdvisorySource = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    PackagesScanned = table.Column<int>(type: "integer", nullable: true),
                    Ecosystems = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    ReportedAdvisories = table.Column<string>(type: "jsonb", nullable: true),
                    RawReportArtifactId = table.Column<Guid>(type: "uuid", nullable: true),
                    RawOutputPruned = table.Column<bool>(type: "boolean", nullable: false),
                    IngestedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScanRuns", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ScanRuns_ComponentVersions_ComponentVersionId",
                        column: x => x.ComponentVersionId,
                        principalTable: "ComponentVersions",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_ScanRuns_RawReportArtifacts_RawReportArtifactId",
                        column: x => x.RawReportArtifactId,
                        principalTable: "RawReportArtifacts",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ScanRuns_ComponentVersionId_Scanner_CompletedAt",
                table: "ScanRuns",
                columns: new[] { "ComponentVersionId", "Scanner", "CompletedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_ScanRuns_RawReportArtifactId",
                table: "ScanRuns",
                column: "RawReportArtifactId");

            // TFND-272 backfill: each existing receipt is the one run that survived the overwrite, so it
            // becomes that run, and the receipt points at it. Earlier rescans are gone and cannot be
            // recovered; no raw output was ever kept, so these runs say "raw output not retained".
            // The run reuses the receipt's id — gen_random_uuid() would need pgcrypto on older Postgres.
            migrationBuilder.Sql("""
                INSERT INTO "ScanRuns" ("Id", "ComponentVersionId", "Scanner", "Status", "StartedAt", "CompletedAt",
                    "FindingsCount", "ToolName", "ToolVersion", "Notes", "GateStatus", "GateDetails",
                    "RawOutputPruned", "IngestedAt")
                SELECT "Id", "ComponentVersionId", "Scanner", "Status", "StartedAt", "CompletedAt",
                    "FindingsCount", "ToolName", "ToolVersion", "Notes", "GateStatus", "GateDetails",
                    FALSE, "IngestedAt"
                FROM "ScanRunReceipts";
                UPDATE "ScanRunReceipts" SET "LatestRunId" = "Id";
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ScanRuns");

            migrationBuilder.DropColumn(
                name: "LatestRunId",
                table: "ScanRunReceipts");
        }
    }
}
