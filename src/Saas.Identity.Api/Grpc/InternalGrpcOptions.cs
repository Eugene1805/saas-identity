using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Saas.Identity.Api.Grpc;

internal sealed class InternalGrpcOptions
{
    public const string SectionName = "InternalGrpc";
    public const string ServiceKeyHeaderName = "x-internal-service-key";
    public const int MinimumLegacyKeyBytes = 16;
    public const int MinimumStrictKeyBytes = 32;

    public bool RequireTls { get; set; } = true;

    public string ServerCertificatePath { get; set; } = string.Empty;

    public string ServerPrivateKeyPath { get; set; } = string.Empty;

    public string ApiKey { get; set; } = string.Empty;

    public string ProvisioningApiKey { get; set; } = string.Empty;

    public string ProvisioningApiKeyFilePath { get; set; } = string.Empty;

    public Dictionary<string, string> DirectoryConsumerKeys { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> DirectoryConsumerKeyFilePaths { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public LoadedInternalGrpcMaterial ValidateAndLoadMaterial(bool allowInsecureTransport)
    {
        if (!RequireTls && !allowInsecureTransport)
        {
            throw new InvalidOperationException(
                "InternalGrpc:RequireTls no puede deshabilitarse fuera de Development (prohibido fallback a h2c).");
        }

        X509Certificate2? certificate = null;
        if (RequireTls)
        {
            var certPath = ValidateRequiredFilePath(ServerCertificatePath, "InternalGrpc:ServerCertificatePath");
            var keyPath = ValidateRequiredFilePath(ServerPrivateKeyPath, "InternalGrpc:ServerPrivateKeyPath");
            certificate = LoadTlsCertificate(certPath, keyPath);
        }

        var provisioningDigest = LoadProvisioningKeyDigest();
        var directoryDigests = LoadDirectoryConsumerKeyDigests(provisioningDigest);

        return new LoadedInternalGrpcMaterial(RequireTls, certificate, provisioningDigest, directoryDigests);
    }

    private byte[] LoadProvisioningKeyDigest()
    {
        if (!string.IsNullOrWhiteSpace(ProvisioningApiKeyFilePath))
        {
            var fullPath = ValidateRequiredFilePath(ProvisioningApiKeyFilePath, "InternalGrpc:ProvisioningApiKeyFilePath");
            var rawFromFile = File.ReadAllText(fullPath).Trim();
            return HashAndValidateKey(rawFromFile, MinimumStrictKeyBytes, "InternalGrpc:ProvisioningApiKeyFilePath");
        }

        if (!string.IsNullOrWhiteSpace(ProvisioningApiKey))
        {
            return HashAndValidateKey(ProvisioningApiKey.Trim(), MinimumStrictKeyBytes, "InternalGrpc:ProvisioningApiKey");
        }

        if (!string.IsNullOrWhiteSpace(ApiKey))
        {
            return HashAndValidateKey(ApiKey.Trim(), MinimumLegacyKeyBytes, "InternalGrpc:ApiKey");
        }

        throw new InvalidOperationException(
            "Configura InternalGrpc:ProvisioningApiKey (o ApiKey heredada) antes de iniciar saas-identity.");
    }

    private Dictionary<string, byte[]> LoadDirectoryConsumerKeyDigests(byte[] provisioningDigest)
    {
        var digests = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);

        foreach (var (consumer, filePath) in DirectoryConsumerKeyFilePaths)
        {
            if (string.IsNullOrWhiteSpace(filePath))
            {
                continue;
            }

            var name = NormalizeConsumerName(consumer);
            var fullPath = ValidateRequiredFilePath(filePath, $"InternalGrpc:DirectoryConsumerKeyFilePaths:{name}");
            var raw = File.ReadAllText(fullPath).Trim();
            var digest = HashAndValidateKey(raw, MinimumStrictKeyBytes, $"InternalGrpc:DirectoryConsumerKeyFilePaths:{name}");
            EnsureDistinctFromProvisioning(digest, provisioningDigest, name);
            digests[name] = digest;
        }

        foreach (var (consumer, rawKey) in DirectoryConsumerKeys)
        {
            if (string.IsNullOrWhiteSpace(rawKey))
            {
                continue;
            }

            var name = NormalizeConsumerName(consumer);
            if (digests.ContainsKey(name))
            {
                throw new InvalidOperationException(
                    $"Credencial duplicada para el consumidor de directorio '{name}'.");
            }

            var digest = HashAndValidateKey(rawKey.Trim(), MinimumStrictKeyBytes, $"InternalGrpc:DirectoryConsumerKeys:{name}");
            EnsureDistinctFromProvisioning(digest, provisioningDigest, name);
            digests[name] = digest;
        }

        return digests;
    }

    private static string NormalizeConsumerName(string consumer)
    {
        var trimmed = consumer?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            throw new InvalidOperationException("El nombre del consumidor en DirectoryConsumerKeys no puede estar vacío.");
        }

        return trimmed;
    }

    private static void EnsureDistinctFromProvisioning(byte[] directoryDigest, byte[] provisioningDigest, string consumer)
    {
        if (CryptographicOperations.FixedTimeEquals(directoryDigest, provisioningDigest))
        {
            throw new InvalidOperationException(
                $"La credencial de directorio para '{consumer}' debe ser independiente de la credencial de aprovisionamiento.");
        }
    }

    private static byte[] HashAndValidateKey(string rawKey, int minBytes, string settingName)
    {
        var keyBytes = Encoding.UTF8.GetBytes(rawKey);
        try
        {
            if (keyBytes.Length < minBytes)
            {
                throw new InvalidOperationException(
                    $"{settingName} debe tener al menos {minBytes} bytes UTF-8.");
            }

            return SHA256.HashData(keyBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    private static string ValidateRequiredFilePath(string? rawPath, string settingName)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Contains("..", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"{settingName} debe ser una ruta de archivo válida sin segmentos '..'.");
        }

        var fullPath = Path.GetFullPath(rawPath.Trim());
        if (!File.Exists(fullPath))
        {
            throw new InvalidOperationException($"{settingName} no existe en el sistema de archivos.");
        }

        return fullPath;
    }

    private static X509Certificate2 LoadTlsCertificate(string certPath, string keyPath)
    {
        using var pemCert = X509Certificate2.CreateFromPemFile(certPath, keyPath);
        if (!pemCert.HasPrivateKey)
        {
            throw new InvalidOperationException("El certificado TLS de InternalGrpc debe incluir clave privada.");
        }

        var pkcs12Bytes = pemCert.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pkcs12Bytes, ReadOnlySpan<char>.Empty);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs12Bytes);
        }
    }
}

internal sealed class LoadedInternalGrpcMaterial(
    bool requireTls,
    X509Certificate2? serverCertificate,
    byte[] provisioningKeyDigest,
    IReadOnlyDictionary<string, byte[]> directoryConsumerKeyDigests) : IDisposable
{
    public bool RequireTls { get; } = requireTls;
    public X509Certificate2? ServerCertificate { get; } = serverCertificate;
    public byte[] ProvisioningKeyDigest { get; } = provisioningKeyDigest;
    public IReadOnlyDictionary<string, byte[]> DirectoryConsumerKeyDigests { get; } = directoryConsumerKeyDigests;

    public void Dispose()
    {
        ServerCertificate?.Dispose();
        CryptographicOperations.ZeroMemory(ProvisioningKeyDigest);
        foreach (var digest in DirectoryConsumerKeyDigests.Values)
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }
}
