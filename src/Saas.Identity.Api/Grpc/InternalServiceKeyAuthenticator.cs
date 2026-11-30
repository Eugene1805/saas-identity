using System.Security.Cryptography;
using System.Text;
using Grpc.Core;

namespace Saas.Identity.Api.Grpc;

internal sealed class InternalServiceKeyAuthenticator(LoadedInternalGrpcMaterial material)
{
    public void EnsureProvisioningAuthenticated(Metadata? headers, ILogger logger, string operationName)
    {
        if (material.ProvisioningKeyDigest.Length != SHA256.HashSizeInBytes)
        {
            logger.LogError(
                "Llamada gRPC rechazada (fail-closed) por configuración inválida de credencial interna en {Operation}.",
                operationName);
            throw Unauthenticated();
        }

        var presentedDigest = ExtractAndHashPresentedKey(headers, logger, operationName);
        if (!CryptographicOperations.FixedTimeEquals(material.ProvisioningKeyDigest, presentedDigest))
        {
            logger.LogWarning(
                "Llamada gRPC con credencial inválida rechazada en {Operation}.",
                operationName);
            throw Unauthenticated();
        }
    }

    public string EnsureDirectoryAuthenticated(Metadata? headers, ILogger logger, string operationName)
    {
        if (material.DirectoryConsumerKeyDigests.Count == 0)
        {
            logger.LogError(
                "Llamada gRPC rechazada (fail-closed) porque no hay consumidores autorizados configurados para {Operation}.",
                operationName);
            throw Unauthenticated();
        }

        var presentedDigest = ExtractAndHashPresentedKey(headers, logger, operationName);
        string? matchedConsumer = null;

        foreach (var (consumer, expectedDigest) in material.DirectoryConsumerKeyDigests)
        {
            if (expectedDigest.Length == SHA256.HashSizeInBytes
                && CryptographicOperations.FixedTimeEquals(expectedDigest, presentedDigest))
            {
                matchedConsumer = consumer;
            }
        }

        if (matchedConsumer is null)
        {
            logger.LogWarning(
                "Llamada gRPC no autorizada rechazada en {Operation}.",
                operationName);
            throw Unauthenticated();
        }

        return matchedConsumer;
    }

    private static byte[] ExtractAndHashPresentedKey(Metadata? headers, ILogger logger, string operationName)
    {
        if (headers is null)
        {
            logger.LogWarning("Llamada gRPC sin metadatos rechazada en {Operation}.", operationName);
            throw Unauthenticated();
        }

        var matchingEntries = headers
            .Where(e => string.Equals(e.Key, InternalGrpcOptions.ServiceKeyHeaderName, StringComparison.OrdinalIgnoreCase) && !e.IsBinary)
            .ToList();

        if (matchingEntries.Count != 1 || string.IsNullOrEmpty(matchingEntries[0].Value))
        {
            logger.LogWarning(
                "Llamada gRPC con encabezado x-internal-service-key ausente, vacío o duplicado ({HeaderCount}) rechazada en {Operation}.",
                matchingEntries.Count,
                operationName);
            throw Unauthenticated();
        }

        var rawBytes = Encoding.UTF8.GetBytes(matchingEntries[0].Value);
        try
        {
            return SHA256.HashData(rawBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawBytes);
        }
    }

    private static RpcException Unauthenticated() =>
        new(new Status(
            StatusCode.Unauthenticated,
            "[IDENTITY_UNAUTHENTICATED] Credencial interna x-internal-service-key inválida, ausente o duplicada."));
}
