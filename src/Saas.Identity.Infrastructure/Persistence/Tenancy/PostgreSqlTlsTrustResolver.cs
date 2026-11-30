using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Saas.Identity.Infrastructure.Persistence.Tenancy;

public sealed record ResolvedPostgreSqlTrust(string CaCertificatePath, bool UsedLegacyCa);

public sealed class PostgreSqlTlsTrustResolver(
    IOptionsMonitor<TenantDatabasesOptions> optionsMonitor,
    ILogger<PostgreSqlTlsTrustResolver>? logger = null)
{
    public bool TryResolveTrust(
        Guid tenantId,
        string host,
        out ResolvedPostgreSqlTrust? resolvedTrust)
    {
        resolvedTrust = null;
        var effectiveLogger = logger ?? (ILogger)NullLogger.Instance;
        var cfg = optionsMonitor.CurrentValue;

        var trustDir = ResolveSafeTrustDirectory(cfg.TrustDirectory, effectiveLogger);
        if (trustDir is null)
        {
            return false;
        }

        var commonFileName = ValidateSafeCaFileName(cfg.CommonCaFileName, "CommonCaFileName", effectiveLogger);
        if (commonFileName is null)
        {
            return false;
        }

        var legacy = cfg.LegacyLabException ?? new TenantLegacyTlsExceptionOptions();
        var useLegacy = legacy.Enabled && legacy.MatchesConnection(tenantId, host);

        string? selectedFileName;
        if (useLegacy)
        {
            selectedFileName = ValidateLegacyException(legacy, commonFileName, effectiveLogger);
        }
        else
        {
            selectedFileName = commonFileName;
        }

        if (selectedFileName is null)
        {
            return false;
        }

        var fullCaPath = CombineAndVerifyInsideDirectory(trustDir, selectedFileName, effectiveLogger);
        if (fullCaPath is null || !VerifyReadableX509Pem(fullCaPath, tenantId, useLegacy, effectiveLogger))
        {
            return false;
        }

        resolvedTrust = new ResolvedPostgreSqlTrust(fullCaPath, useLegacy);
        return true;
    }

    private static string? ValidateLegacyException(
        TenantLegacyTlsExceptionOptions legacy,
        string commonFileName,
        ILogger logger)
    {
        var legacyFileName = ValidateSafeCaFileName(legacy.CaFileName, "LegacyLabException:CaFileName", logger);
        if (legacyFileName is null)
        {
            return null;
        }

        if (string.Equals(legacyFileName, commonFileName, StringComparison.Ordinal))
        {
            logger.LogError("El archivo CA de LegacyLabException debe ser distinto al CA común.");
            return null;
        }

        return legacyFileName;
    }

    private static string? ResolveSafeTrustDirectory(string? rawTrustDirectory, ILogger logger)
    {
        if (string.IsNullOrWhiteSpace(rawTrustDirectory) || rawTrustDirectory.Contains("..", StringComparison.Ordinal))
        {
            logger.LogError("El directorio de confianza TLS de PostgreSQL es inválido o contiene '..'.");
            return null;
        }

        try
        {
            var fullDir = Path.GetFullPath(rawTrustDirectory.Trim());
            if (!Directory.Exists(fullDir))
            {
                logger.LogError("El directorio de confianza TLS de PostgreSQL no existe.");
                return null;
            }

            return fullDir;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            logger.LogError("No se pudo resolver la ruta del directorio TLS de PostgreSQL ({ExceptionType}).", ex.GetType().Name);
            return null;
        }
    }

    private static string? ValidateSafeCaFileName(string? fileName, string settingName, ILogger logger)
    {
        if (string.IsNullOrWhiteSpace(fileName) ||
            !string.Equals(fileName, fileName.Trim(), StringComparison.Ordinal) ||
            fileName.Contains("..", StringComparison.Ordinal) ||
            fileName.Contains('/', StringComparison.Ordinal) ||
            fileName.Contains('\\', StringComparison.Ordinal))
        {
            logger.LogError("El nombre de archivo CA '{SettingName}' es inválido.", settingName);
            return null;
        }

        return fileName;
    }

    private static string? CombineAndVerifyInsideDirectory(string trustDir, string fileName, ILogger logger)
    {
        var combined = Path.GetFullPath(Path.Combine(trustDir, fileName));
        var normalizedRoot = trustDir.EndsWith(Path.DirectorySeparatorChar)
            ? trustDir
            : trustDir + Path.DirectorySeparatorChar;

        if (!combined.StartsWith(normalizedRoot, StringComparison.Ordinal))
        {
            logger.LogError("La ruta del certificado CA escapa del directorio de confianza configurado.");
            return null;
        }

        if (!File.Exists(combined))
        {
            logger.LogError("No se encontró el archivo de certificado CA requerido en el directorio de confianza.");
            return null;
        }

        return combined;
    }

    private static bool VerifyReadableX509Pem(string fullCaPath, Guid tenantId, bool isLegacy, ILogger logger)
    {
        try
        {
            using var cert = X509CertificateLoader.LoadCertificateFromFile(fullCaPath);
            if (cert.RawData.Length == 0)
            {
                logger.LogError("El certificado CA de PostgreSQL está vacío para TenantId={TenantId}.", tenantId);
                return false;
            }

            return true;
        }
        catch (CryptographicException)
        {
            logger.LogError(
                "El archivo CA de PostgreSQL contiene material X.509 inválido (TenantId={TenantId}, IsLegacy={IsLegacy}).",
                tenantId,
                isLegacy);
            return false;
        }
        catch (IOException)
        {
            logger.LogError(
                "Error de E/S al leer el certificado CA de PostgreSQL (TenantId={TenantId}, IsLegacy={IsLegacy}).",
                tenantId,
                isLegacy);
            return false;
        }
    }
}
