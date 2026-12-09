using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <inheritdoc />
    public partial class Tfnd276_FindingCodeContext : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "CodeContext",
                table: "Findings",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "CodeContextFirstLine",
                table: "Findings",
                type: "integer",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "CodeContext",
                table: "Findings");

            migrationBuilder.DropColumn(
                name: "CodeContextFirstLine",
                table: "Findings");
        }
    }
}
