using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Saas.Identity.Infrastructure.Persistence.Configurations;

internal sealed class TenantMetadataConfiguration : IEntityTypeConfiguration<TenantMetadataRow>
{
    public void Configure(EntityTypeBuilder<TenantMetadataRow> builder)
    {
        builder.ToTable(
            "tenant_metadata",
            table => table.HasCheckConstraint("ck_identity_tenant_metadata_singleton", "singleton_id = 1"));

        builder.HasKey(x => x.SingletonId);

        builder.Property(x => x.SingletonId)
            .HasColumnName("singleton_id")
            .ValueGeneratedNever();

        builder.Property(x => x.TenantId)
            .HasColumnName("tenant_id")
            .IsRequired();

        builder.Property(x => x.InitializedAtUtc)
            .HasColumnName("initialized_at_utc")
            .IsRequired();

        builder.Property(x => x.InitialProvisioningRequestId)
            .HasColumnName("initial_provisioning_request_id")
            .HasMaxLength(128);
    }
}
