using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;

namespace Saas.Identity.IntegrationTests;

internal static class TlsTestPkiHelper
{
    public static (X509Certificate2 Cert, RSA Key) CreateCertificateAuthority(string subjectName)
    {
        var key = RSA.Create(2048);
        var request = new CertificateRequest(
            subjectName,
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
            critical: true));

        var now = DateTimeOffset.UtcNow;
        var cert = request.CreateSelfSigned(now.AddMinutes(-10), now.AddDays(30));
        return (cert, key);
    }

    public static (string CertPem, string KeyPem) CreateSignedServerCertificate(
        string commonName,
        X509Certificate2 issuerCert,
        RSA issuerKey,
        IEnumerable<string> dnsSans,
        IEnumerable<IPAddress> ipSans)
    {
        using var serverKey = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={commonName}",
            serverKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1")],
            critical: false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        foreach (var dns in dnsSans)
        {
            sanBuilder.AddDnsName(dns);
        }

        foreach (var ip in ipSans)
        {
            sanBuilder.AddIpAddress(ip);
        }

        request.CertificateExtensions.Add(sanBuilder.Build());

        var serial = RandomNumberGenerator.GetBytes(12);
        serial[0] &= 0x7F;

        X509Certificate2? ownedIssuerWithKey = null;
        try
        {
            var issuerWithKey = issuerCert.HasPrivateKey
                ? issuerCert
                : ownedIssuerWithKey = issuerCert.CopyWithPrivateKey(issuerKey);
            using var signedCert = request.Create(issuerWithKey, issuerCert.NotBefore, issuerCert.NotAfter, serial);
            return (signedCert.ExportCertificatePem(), serverKey.ExportPkcs8PrivateKeyPem());
        }
        finally
        {
            ownedIssuerWithKey?.Dispose();
        }
    }

    public static IContainer BuildTlsPostgresContainer(
        string database,
        string username,
        string password,
        string certPem,
        string keyPem)
    {
        var startupScript = $$"""
            set -euo pipefail
            mkdir -p /tmp/pgssl /tmp/pgdata
            cat <<'EOF' > /tmp/pgssl/server.crt
            {{certPem.TrimEnd()}}
            EOF
            cat <<'EOF' > /tmp/pgssl/server.key
            {{keyPem.TrimEnd()}}
            EOF
            chown -R postgres:postgres /tmp/pgssl /tmp/pgdata
            chmod 600 /tmp/pgssl/server.key

            su - postgres -c "initdb -D /tmp/pgdata --auth=trust --encoding=UTF8 >/dev/null"
            cat >> /tmp/pgdata/postgresql.conf <<EOF
            listen_addresses = '*'
            port = 5432
            ssl = on
            ssl_cert_file = '/tmp/pgssl/server.crt'
            ssl_key_file = '/tmp/pgssl/server.key'
            password_encryption = 'scram-sha-256'
            EOF

            cat > /tmp/pgdata/pg_hba.conf <<EOF
            local all all trust
            hostssl {{database}} {{username}} all scram-sha-256
            host all {{username}} all reject
            host all all all scram-sha-256
            EOF

            su - postgres -c "pg_ctl -D /tmp/pgdata -l /tmp/pg.log start >/dev/null"
            su - postgres -c "psql -v ON_ERROR_STOP=1 -d postgres" <<SQL
            CREATE ROLE "{{username}}" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{{password}}';
            CREATE DATABASE "{{database}}" OWNER "{{username}}";
            SQL
            exec su - postgres -c "pg_ctl -D /tmp/pgdata stop >/dev/null && postgres -D /tmp/pgdata"
            """;

        return new ContainerBuilder("postgres:17-alpine")
            .WithPortBinding(5432, assignRandomHostPort: true)
            .WithCommand("sh", "-c", startupScript.Replace("\r\n", "\n", StringComparison.Ordinal))
            .WithWaitStrategy(
                Wait.ForUnixContainer()
                    .UntilMessageIsLogged("database system is ready to accept connections")
                    .UntilInternalTcpPortIsAvailable(5432))
            .Build();
    }

    public static string BuildRequireConnectionString(string host, int port, string database, string username, string password) =>
        $"Host={host};Port={port};Database={database};Username={username};Password={password};SslMode=Require;Timeout=5;Command Timeout=15";

    public static string BuildVerifyFullConnectionString(
        string host,
        int port,
        string database,
        string username,
        string password,
        string rootCaPath) =>
        $"Host={host};Port={port};Database={database};Username={username};Password={password};SslMode=VerifyFull;Root Certificate={rootCaPath};Timeout=5;Command Timeout=15";

    public static int AllocateFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public static string NormalizeLineEndings(string text) => text.Replace("\r\n", "\n", StringComparison.Ordinal);

    public static void WriteAsciiFile(string path, string content) =>
        File.WriteAllText(path, NormalizeLineEndings(content), Encoding.ASCII);
}
