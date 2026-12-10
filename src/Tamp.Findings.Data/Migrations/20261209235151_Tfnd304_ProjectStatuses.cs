using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;
using Tamp.Findings.Domain.Entities;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <inheritdoc />
    public partial class Tfnd304_ProjectStatuses : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ProjectStatuses",
                columns: table => new
                {
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: false),
                    Verdict = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    ComponentVersionId = table.Column<Guid>(type: "uuid", nullable: true),
                    CommitSha = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    VersionString = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    LastBuildAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Score = table.Column<double>(type: "double precision", nullable: true),
                    Band = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    PriorScore = table.Column<double>(type: "double precision", nullable: true),
                    DeltaPoints = table.Column<double>(type: "double precision", nullable: true),
                    Gates = table.Column<List<ProjectStatusGate>>(type: "jsonb", nullable: false),
                    BlockingGateKeys = table.Column<string>(type: "jsonb", nullable: false),
                    PolicyId = table.Column<Guid>(type: "uuid", nullable: true),
                    PolicyName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    InputsFingerprint = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    ComputedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ProjectStatuses", x => x.ProjectId);
                    table.ForeignKey(
                        name: "FK_ProjectStatuses_Projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "Projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ProjectStatuses");
        }
    }
}
