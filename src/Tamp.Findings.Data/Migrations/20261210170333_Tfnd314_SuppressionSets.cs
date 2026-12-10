using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <inheritdoc />
    public partial class Tfnd314_SuppressionSets : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "SuppressionSets",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Justification = table.Column<string>(type: "character varying(4096)", maxLength: 4096, nullable: false),
                    OwnerUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    ReviewBy = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ConfirmedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ConfirmedByUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    CreatedByUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SuppressionSets", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SuppressionSetAttachments",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    SetId = table.Column<Guid>(type: "uuid", nullable: false),
                    ClientId = table.Column<Guid>(type: "uuid", nullable: false),
                    ProjectId = table.Column<Guid>(type: "uuid", nullable: true),
                    Reason = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                    AttachedByUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    AttachedByLogin = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    AttachedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DetachedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    DetachedByUserId = table.Column<Guid>(type: "uuid", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SuppressionSetAttachments", x => x.Id);
                    table.ForeignKey(
                        name: "FK_SuppressionSetAttachments_Clients_ClientId",
                        column: x => x.ClientId,
                        principalTable: "Clients",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_SuppressionSetAttachments_Projects_ProjectId",
                        column: x => x.ProjectId,
                        principalTable: "Projects",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_SuppressionSetAttachments_SuppressionSets_SetId",
                        column: x => x.SetId,
                        principalTable: "SuppressionSets",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "SuppressionSetEntries",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    SetId = table.Column<Guid>(type: "uuid", nullable: false),
                    RuleIds = table.Column<List<string>>(type: "text[]", nullable: false),
                    PathGlob = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: false),
                    Scanner = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SuppressionSetEntries", x => x.Id);
                    table.ForeignKey(
                        name: "FK_SuppressionSetEntries_SuppressionSets_SetId",
                        column: x => x.SetId,
                        principalTable: "SuppressionSets",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_SuppressionSetAttachments_ClientId_ProjectId",
                table: "SuppressionSetAttachments",
                columns: new[] { "ClientId", "ProjectId" });

            migrationBuilder.CreateIndex(
                name: "IX_SuppressionSetAttachments_ProjectId",
                table: "SuppressionSetAttachments",
                column: "ProjectId");

            migrationBuilder.CreateIndex(
                name: "IX_SuppressionSetAttachments_SetId_DetachedAt",
                table: "SuppressionSetAttachments",
                columns: new[] { "SetId", "DetachedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_SuppressionSetEntries_SetId",
                table: "SuppressionSetEntries",
                column: "SetId");

            migrationBuilder.CreateIndex(
                name: "IX_SuppressionSets_Name",
                table: "SuppressionSets",
                column: "Name",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "SuppressionSetAttachments");

            migrationBuilder.DropTable(
                name: "SuppressionSetEntries");

            migrationBuilder.DropTable(
                name: "SuppressionSets");
        }
    }
}
