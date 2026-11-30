using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Saas.Identity.Infrastructure.Persistence.Migrations.Tenant
{
    /// <inheritdoc />
    public partial class AddTenantMetadataBinding : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "tenant_metadata",
                schema: "identity",
                columns: table => new
                {
                    singleton_id = table.Column<int>(type: "integer", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    initialized_at_utc = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    initial_provisioning_request_id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_tenant_metadata", x => x.singleton_id);
                    table.CheckConstraint("ck_identity_tenant_metadata_singleton", "singleton_id = 1");
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "tenant_metadata",
                schema: "identity");
        }
    }
}
