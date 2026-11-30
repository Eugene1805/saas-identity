namespace Saas.Identity.Infrastructure.Persistence;

public sealed class TenantMetadataRow
{
    public int SingletonId { get; set; } = 1;

    public Guid TenantId { get; set; }

    public DateTimeOffset InitializedAtUtc { get; set; }

    public string? InitialProvisioningRequestId { get; set; }
}
