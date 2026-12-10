using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Tamp.Findings.Data.Migrations
{
    /// <summary>
    /// TFND-309 (phase 3 of TFND-306): commit statuses for Forgejo/Gitea, GitLab, Azure DevOps and Bitbucket
    /// Data Center.
    ///
    ///  1. A source host gains <c>StatusCredentialProtected</c>: the status token, as Data Protection
    ///     ciphertext under its own purpose (ProviderSecretProtector.StatusTokenPurpose). Null everywhere;
    ///     an operator enters one per host.
    ///  2. Data: hosts of those four kinds registered before now were given no API address (TFND-308 had no
    ///     publisher for them). They get the default SourceHostApi.DefaultFor derives, so a host's row says
    ///     where its statuses would go before anyone switches them on. WebBaseUrl is stored without a
    ///     trailing slash; rtrim is belt and braces.
    ///
    /// Down drops the column and puts back the null API address where the row still holds the default.
    /// </summary>
    public partial class Tfnd309_StatusToken : Migration
    {
        // SourceHostApi.DefaultFor, as SQL. Kept beside each other so a reader can compare them.
        private static readonly (string Kind, string Suffix)[] Defaults =
        [
            ("Forgejo", "/api/v1/"),
            ("GitLab", "/api/v4/"),
            ("AzureDevOps", "/"),
            ("BitbucketDataCenter", "/rest/"),
        ];

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "StatusCredentialProtected",
                table: "SourceHosts",
                type: "text",
                nullable: true);

            foreach (var (kind, suffix) in Defaults)
                migrationBuilder.Sql(
                    $"UPDATE \"SourceHosts\" SET \"ApiBaseUrl\" = rtrim(\"WebBaseUrl\", '/') || '{suffix}' " +
                    $"WHERE \"Kind\" = '{kind}' AND \"ApiBaseUrl\" IS NULL;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "StatusCredentialProtected",
                table: "SourceHosts");

            foreach (var (kind, suffix) in Defaults)
                migrationBuilder.Sql(
                    $"UPDATE \"SourceHosts\" SET \"ApiBaseUrl\" = NULL " +
                    $"WHERE \"Kind\" = '{kind}' AND \"ApiBaseUrl\" = rtrim(\"WebBaseUrl\", '/') || '{suffix}';");
        }
    }
}
