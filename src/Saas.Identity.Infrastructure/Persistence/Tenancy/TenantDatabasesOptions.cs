namespace Saas.Identity.Infrastructure.Persistence.Tenancy;

public sealed class TenantDatabasesOptions
{
    public const string SectionName = "TenantDatabases";
    public const string DefaultTrustDirectory = "/etc/saas/pki/postgresql";
    public const string DefaultCommonCaFileName = "ca.crt";
    public const string DefaultServiceDnsSuffix = "svc";
    public const string DefaultNamespace = "saas-tenant-databases";
    public const string DefaultDatabaseName = "identity";
    public const string DefaultUsername = "identity_owner";
    public const int DefaultAllowedPort = 5432;

    public string? SecretsDirectory { get; set; }

    public Dictionary<string, string> Connections { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public bool RequireVerifyFull { get; set; }

    public string TrustDirectory { get; set; } = DefaultTrustDirectory;

    public string CommonCaFileName { get; set; } = DefaultCommonCaFileName;

    public bool EnforceDestinationPolicy { get; set; }

    public string ExpectedNamespace { get; set; } = DefaultNamespace;

    public string ServiceDnsSuffix { get; set; } = DefaultServiceDnsSuffix;

    public int AllowedPort { get; set; } = DefaultAllowedPort;

    public string ExpectedDatabaseName { get; set; } = DefaultDatabaseName;

    public string ExpectedUsername { get; set; } = DefaultUsername;

    public TenantLegacyTlsExceptionOptions LegacyLabException { get; set; } = new();
}

public sealed class TenantLegacyTlsExceptionOptions
{
    public const string DefaultLegacyCaFileName = "legacy-lab-ca.crt";

    public bool Enabled { get; set; }

    public Guid? TenantId { get; set; }

    public string ExpectedHost { get; set; } = string.Empty;

    public string CaFileName { get; set; } = DefaultLegacyCaFileName;

    public bool MatchesConnection(Guid tenantId, string host) =>
        Enabled
        && TenantId.HasValue
        && TenantId.Value != Guid.Empty
        && TenantId.Value == tenantId
        && !string.IsNullOrWhiteSpace(ExpectedHost)
        && !string.IsNullOrWhiteSpace(host)
        && string.Equals(ExpectedHost.Trim(), host.Trim(), StringComparison.OrdinalIgnoreCase);
}
