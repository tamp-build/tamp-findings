using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <summary>
    /// TFND-308 (phase 2 of TFND-306): GitHub Enterprise Server.
    ///
    /// Three changes, one of them data:
    ///  1. A source host gains its API address (kind-agnostic; TFND-309 reuses it) and the write-back
    ///     settings. github.com gets api.github.com; any GitHub Enterprise Server row already registered
    ///     gets its web address + /api/v3/, the default the service derives.
    ///  2. The GitHub App moves from InstanceSettings onto the built-in github.com host: id, private key,
    ///     check name and the on/off switch, copied verbatim. The key's ciphertext is copied, not
    ///     re-encrypted — it stays under the same Data Protection purpose, so the key ring that sealed it
    ///     opens it — which is what makes github.com checks behave exactly as before. Only then are the
    ///     instance columns dropped.
    ///  3. A GitHub OAuth identity provider gains an optional Enterprise Server address (null = github.com,
    ///     which every existing provider is).
    ///
    /// Down copies github.com's App back to the instance row and drops the rest; an Enterprise host's App
    /// cannot survive it, because the old columns could only ever mean github.com.
    ///
    /// Covered by GitHubEnterpriseMigrationTests (a scratch database migrated down and up around real rows).
    /// </summary>
    public partial class Tfnd308_GitHubEnterprise : Migration
    {
        private const string GitHubComId = "6a1f0c9e-3b7d-4e52-9c1a-2f0e8d4b5a01";
        private const string SettingsId = "00000000-0000-0000-0000-000000000001";

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ApiBaseUrl",
                table: "SourceHosts",
                type: "character varying(512)",
                maxLength: 512,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "GitHubAppId",
                table: "SourceHosts",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "GitHubAppPrivateKeyProtected",
                table: "SourceHosts",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "StatusEnabled",
                table: "SourceHosts",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "StatusName",
                table: "SourceHosts",
                type: "character varying(128)",
                maxLength: 128,
                nullable: false,
                defaultValue: "tamp.findings");

            migrationBuilder.AddColumn<string>(
                name: "GitHubBaseUrl",
                table: "IdentityProviders",
                type: "character varying(512)",
                maxLength: 512,
                nullable: true);

            // API addresses, as SourceHostApi.DefaultFor derives them.
            migrationBuilder.Sql(
                "UPDATE \"SourceHosts\" SET \"ApiBaseUrl\" = 'https://api.github.com/' WHERE \"Kind\" = 'GitHub';");
            migrationBuilder.Sql(
                "UPDATE \"SourceHosts\" SET \"ApiBaseUrl\" = rtrim(\"WebBaseUrl\", '/') || '/api/v3/' " +
                "WHERE \"Kind\" = 'GitHubEnterprise';");

            // The instance-wide GitHub App, onto github.com. Verbatim, ciphertext included.
            migrationBuilder.Sql(
                "UPDATE \"SourceHosts\" h SET " +
                "\"GitHubAppId\" = s.\"GitHubAppId\", " +
                "\"GitHubAppPrivateKeyProtected\" = s.\"GitHubAppPrivateKeyProtected\", " +
                "\"StatusName\" = COALESCE(NULLIF(s.\"GitHubCheckName\", ''), 'tamp.findings'), " +
                "\"StatusEnabled\" = s.\"GitHubChecksEnabled\" " +
                $"FROM \"InstanceSettings\" s WHERE h.\"Id\" = '{GitHubComId}' AND s.\"Id\" = '{SettingsId}';");

            migrationBuilder.DropColumn(
                name: "GitHubAppId",
                table: "InstanceSettings");

            migrationBuilder.DropColumn(
                name: "GitHubAppPrivateKeyProtected",
                table: "InstanceSettings");

            migrationBuilder.DropColumn(
                name: "GitHubCheckName",
                table: "InstanceSettings");

            migrationBuilder.DropColumn(
                name: "GitHubChecksEnabled",
                table: "InstanceSettings");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "GitHubAppId",
                table: "InstanceSettings",
                type: "character varying(32)",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "GitHubAppPrivateKeyProtected",
                table: "InstanceSettings",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "GitHubCheckName",
                table: "InstanceSettings",
                type: "character varying(128)",
                maxLength: 128,
                nullable: false,
                defaultValue: "tamp.findings");

            migrationBuilder.AddColumn<bool>(
                name: "GitHubChecksEnabled",
                table: "InstanceSettings",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.Sql(
                "UPDATE \"InstanceSettings\" s SET " +
                "\"GitHubAppId\" = h.\"GitHubAppId\", " +
                "\"GitHubAppPrivateKeyProtected\" = h.\"GitHubAppPrivateKeyProtected\", " +
                "\"GitHubCheckName\" = h.\"StatusName\", " +
                "\"GitHubChecksEnabled\" = h.\"StatusEnabled\" " +
                $"FROM \"SourceHosts\" h WHERE h.\"Id\" = '{GitHubComId}' AND s.\"Id\" = '{SettingsId}';");

            migrationBuilder.DropColumn(
                name: "ApiBaseUrl",
                table: "SourceHosts");

            migrationBuilder.DropColumn(
                name: "GitHubAppId",
                table: "SourceHosts");

            migrationBuilder.DropColumn(
                name: "GitHubAppPrivateKeyProtected",
                table: "SourceHosts");

            migrationBuilder.DropColumn(
                name: "StatusEnabled",
                table: "SourceHosts");

            migrationBuilder.DropColumn(
                name: "StatusName",
                table: "SourceHosts");

            migrationBuilder.DropColumn(
                name: "GitHubBaseUrl",
                table: "IdentityProviders");
        }
    }
}
