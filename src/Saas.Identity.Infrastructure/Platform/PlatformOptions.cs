using System.Text;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.Infrastructure.Platform;

public sealed class PlatformTenantSeedEntry
{
    public Guid TenantId { get; init; }
    public string Slug { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public TenantOperationalState State { get; init; }
    public int MaxActiveAccounts { get; init; }
}

public sealed class PlatformOptions
{
    public const string SectionName = "Platform";

    public string Mode { get; init; } = "Local";
    public string GrpcAddress { get; init; } = "https://platform-api:8092";
    public string ServerCaCertificatePath { get; init; } = string.Empty;
    public string InternalServiceKey { get; init; } = string.Empty;
    public string InternalServiceKeyFilePath { get; init; } = string.Empty;
    public int TimeoutSeconds { get; init; } = 3;
    public bool SimulateUnavailable { get; init; }
    public List<PlatformTenantSeedEntry> Tenants { get; init; } = [];

    public string ResolveInternalServiceKey()
    {
        if (!string.IsNullOrWhiteSpace(InternalServiceKeyFilePath))
        {
            var rawPath = InternalServiceKeyFilePath.Trim();
            if (rawPath.Contains("..", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "Platform:InternalServiceKeyFilePath no debe contener segmentos '..'.");
            }

            var fullPath = Path.GetFullPath(rawPath);
            if (!File.Exists(fullPath))
            {
                throw new InvalidOperationException(
                    "El archivo configurado en Platform:InternalServiceKeyFilePath no existe.");
            }

            return File.ReadAllText(fullPath, Encoding.UTF8).Trim();
        }

        return InternalServiceKey.Trim();
    }
}
