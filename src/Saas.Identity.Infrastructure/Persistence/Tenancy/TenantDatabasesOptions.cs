using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Npgsql;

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

    public int PreparationLockTimeoutSeconds { get; set; } = 10;

    public bool EnforceDestinationPolicy { get; set; }

    public string ExpectedNamespace { get; set; } = DefaultNamespace;

    public string ServiceDnsSuffix { get; set; } = DefaultServiceDnsSuffix;

    public int AllowedPort { get; set; } = DefaultAllowedPort;

    public string ExpectedDatabaseName { get; set; } = DefaultDatabaseName;

    public string ExpectedUsername { get; set; } = DefaultUsername;

    public TenantLegacyTlsExceptionOptions LegacyLabException { get; set; } = new();
}

public sealed class GlobalDatabaseOptions
{
    public const string SectionName = "GlobalDatabase";

    public string ConnectionStringFilePath { get; set; } = string.Empty;

    public bool RequireVerifyFull { get; set; }

    public string TrustDirectory { get; set; } = TenantDatabasesOptions.DefaultTrustDirectory;

    public string CaFileName { get; set; } = TenantDatabasesOptions.DefaultCommonCaFileName;

    public string ResolveAndValidateConnectionString(
        IConfiguration configuration,
        TenantDatabasesOptions tenantDbOptions,
        bool isProduction)
    {
        string? rawConnectionString;
        if (!string.IsNullOrWhiteSpace(ConnectionStringFilePath))
        {
            var rawPath = ConnectionStringFilePath.Trim();
            if (rawPath.Contains("..", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "GlobalDatabase:ConnectionStringFilePath no debe contener segmentos '..'.");
            }

            var fullPath = Path.GetFullPath(rawPath);
            if (!File.Exists(fullPath))
            {
                throw new InvalidOperationException(
                    "El archivo configurado en GlobalDatabase:ConnectionStringFilePath no existe.");
            }

            rawConnectionString = File.ReadAllText(fullPath).Trim();
        }
        else
        {
            rawConnectionString = configuration.GetConnectionString("IdentityGlobalDb")
                ?? configuration.GetConnectionString("IdentityDb");
        }

        if (string.IsNullOrWhiteSpace(rawConnectionString))
        {
            throw new InvalidOperationException(
                "Falta ConnectionStrings:IdentityGlobalDb o GlobalDatabase:ConnectionStringFilePath.");
        }

        NpgsqlConnectionStringBuilder builder;
        try
        {
            builder = new NpgsqlConnectionStringBuilder(rawConnectionString);
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException(
                "La cadena de conexion de IdentityGlobalDb no tiene formato PostgreSQL valido.",
                ex);
        }

        if (!RequireVerifyFull && !isProduction)
        {
            return builder.ConnectionString;
        }

        if (!string.IsNullOrWhiteSpace(builder.RootCertificate))
        {
            throw new InvalidOperationException(
                "[IDENTITY_PG_UNTRUSTED_DSN_CA_PATH] IdentityGlobalDb no puede definir RootCertificate arbitrario en modo VerifyFull.");
        }

        if (builder.TryGetValue("Trust Server Certificate", out var tscValue) &&
            bool.TryParse(tscValue?.ToString(), out var tscEnabled) &&
            tscEnabled)
        {
            throw new InvalidOperationException(
                "[IDENTITY_PG_TLS_DOWNGRADE_REJECTED] IdentityGlobalDb no puede usar TrustServerCertificate=true en modo VerifyFull.");
        }

        if (builder.SslMode is not (SslMode.Require or SslMode.VerifyCA or SslMode.VerifyFull))
        {
            throw new InvalidOperationException(
                $"[IDENTITY_PG_TLS_DOWNGRADE_REJECTED] IdentityGlobalDb rechaza SslMode={builder.SslMode} en modo VerifyFull.");
        }

        var rawTrustDir = string.IsNullOrWhiteSpace(TrustDirectory)
            ? tenantDbOptions.TrustDirectory
            : TrustDirectory;
        if (string.IsNullOrWhiteSpace(rawTrustDir) || rawTrustDir.Contains("..", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "[IDENTITY_PG_CA_INVALID] GlobalDatabase:TrustDirectory es invalido o contiene '..'.");
        }

        var fullTrustDir = Path.GetFullPath(rawTrustDir.Trim());
        if (!Directory.Exists(fullTrustDir))
        {
            throw new InvalidOperationException(
                "[IDENTITY_PG_CA_INVALID] GlobalDatabase:TrustDirectory no existe en el sistema de archivos.");
        }

        var rawCaName = string.IsNullOrWhiteSpace(CaFileName)
            ? tenantDbOptions.CommonCaFileName
            : CaFileName;
        if (string.IsNullOrWhiteSpace(rawCaName) ||
            !string.Equals(rawCaName, rawCaName.Trim(), StringComparison.Ordinal) ||
            rawCaName.Contains("..", StringComparison.Ordinal) ||
            rawCaName.Contains('/', StringComparison.Ordinal) ||
            rawCaName.Contains('\\', StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "[IDENTITY_PG_CA_INVALID] GlobalDatabase:CaFileName es invalido.");
        }

        var combinedCa = Path.GetFullPath(Path.Combine(fullTrustDir, rawCaName));
        var normalizedRoot = fullTrustDir.EndsWith(Path.DirectorySeparatorChar)
            ? fullTrustDir
            : fullTrustDir + Path.DirectorySeparatorChar;
        if (!combinedCa.StartsWith(normalizedRoot, StringComparison.Ordinal) || !File.Exists(combinedCa))
        {
            throw new InvalidOperationException(
                "[IDENTITY_PG_CA_INVALID] No se encontro el archivo CA de GlobalDatabase en el directorio de confianza.");
        }

        try
        {
            using var cert = X509CertificateLoader.LoadCertificateFromFile(combinedCa);
            if (cert.RawData.Length == 0)
            {
                throw new InvalidOperationException(
                    "[IDENTITY_PG_CA_INVALID] El certificado CA de GlobalDatabase esta vacio.");
            }
        }
        catch (Exception ex) when (ex is CryptographicException or IOException)
        {
            throw new InvalidOperationException(
                "[IDENTITY_PG_CA_INVALID] El archivo CA de GlobalDatabase no contiene material X.509 valido.",
                ex);
        }

        builder.SslMode = SslMode.VerifyFull;
        builder.RootCertificate = combinedCa;
        builder.PersistSecurityInfo = false;
        return builder.ConnectionString;
    }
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
