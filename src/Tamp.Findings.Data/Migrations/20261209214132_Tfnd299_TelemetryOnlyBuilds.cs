using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <inheritdoc />
    public partial class Tfnd299_TelemetryOnlyBuilds : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "TelemetryOnly",
                table: "ComponentVersions",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            // Backfill: a build that already exists is marked telemetry-only when it holds LLM scan
            // usage and nothing else — the shape /ingest/scan-usage left behind when it was the only
            // post for a commit (tamp-core's ADR Rules Regenerate run on the lab). Fail-safe in the
            // other direction: a build holding any row in any evidence table, or no rows at all
            // (which this backfill cannot classify), keeps counting exactly as it did before.
            migrationBuilder.Sql("""
                UPDATE "ComponentVersions" cv SET "TelemetryOnly" = true
                WHERE EXISTS (SELECT 1 FROM "ScanUsageObservations" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "Findings" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "SbomSnapshots" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "ScanRuns" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "ScanRunReceipts" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "CoverageReports" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "TestRunReports" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "QualityGateResults" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "AnalysisCoverageReports" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "ContainerImages" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "BuildRuns" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "RawReportArtifacts" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "ConformanceFindings" x WHERE x."ComponentVersionId" = cv."Id")
                  AND NOT EXISTS (SELECT 1 FROM "DecisionDiagnostics" x WHERE x."ComponentVersionId" = cv."Id");
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "TelemetryOnly",
                table: "ComponentVersions");
        }
    }
}
