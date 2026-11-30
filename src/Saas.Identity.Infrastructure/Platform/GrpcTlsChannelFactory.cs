using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Grpc.Net.Client;
using Microsoft.Extensions.Logging;

namespace Saas.Identity.Infrastructure.Platform;

internal static class GrpcTlsChannelFactory
{
    private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";

    public static GrpcChannel CreateChannel(
        string grpcAddress,
        string? serverCaCertificatePath,
        ILogger logger)
    {
        if (!Uri.TryCreate(grpcAddress, UriKind.Absolute, out var address) ||
            !string.Equals(address.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "Platform:GrpcAddress debe ser una URI https:// absoluta cuando Platform:Mode=Grpc (prohibido fallback a h2c).");
        }

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            EnableMultipleHttp2Connections = false,
        };

        if (!string.IsNullOrWhiteSpace(serverCaCertificatePath))
        {
            if (serverCaCertificatePath.Contains("..", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "Platform:ServerCaCertificatePath no puede contener segmentos '..'.");
            }

            var customRoots = LoadCaCertificates(Path.GetFullPath(serverCaCertificatePath.Trim()), logger);
            var expectedHost = address.IdnHost;
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                    ValidateServerCertificate(certificate, chain, errors, customRoots, expectedHost),
            };
        }

        return GrpcChannel.ForAddress(address, new GrpcChannelOptions
        {
            HttpHandler = handler,
            DisposeHttpClient = true,
        });
    }

    internal static X509Certificate2Collection LoadCaCertificates(string path, ILogger logger)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            certificates.ImportFromPemFile(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or UnauthorizedAccessException or CryptographicException or IOException)
        {
            logger.LogError("No fue posible cargar el certificado CA de Platform ({ExceptionType}).", ex.GetType().Name);
            throw new InvalidOperationException("No fue posible cargar Platform:ServerCaCertificatePath.", ex);
        }

        if (certificates.Count == 0)
        {
            throw new InvalidOperationException("Platform:ServerCaCertificatePath no contiene certificados válidos.");
        }

        return certificates;
    }

    internal static bool ValidateServerCertificate(
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors policyErrors,
        X509Certificate2Collection customRoots,
        string expectedHost)
    {
        if (certificate is null || string.IsNullOrWhiteSpace(expectedHost))
        {
            return false;
        }

        if ((policyErrors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
        {
            return false;
        }

        X509Certificate2? ownedCert = null;
        try
        {
            var cert2 = certificate as X509Certificate2;
            if (cert2 is null)
            {
                ownedCert = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                cert2 = ownedCert;
            }

            if (!cert2.MatchesHostname(expectedHost, allowWildcards: true, allowCommonName: true))
            {
                return false;
            }

            using var customChain = new X509Chain();
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.CustomTrustStore.AddRange(customRoots);
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            customChain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthenticationOid));

            if (chain is not null)
            {
                foreach (var element in chain.ChainElements)
                {
                    customChain.ChainPolicy.ExtraStore.Add(element.Certificate);
                }
            }

            return customChain.Build(cert2);
        }
        finally
        {
            ownedCert?.Dispose();
        }
    }
}
