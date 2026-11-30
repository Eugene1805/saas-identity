using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Saas.Identity.Infrastructure.Email;
using Saas.Identity.Infrastructure.Persistence.Tenancy;
using Saas.Identity.Infrastructure.Platform;
using Saas.Identity.Infrastructure.Security;

namespace Saas.Identity.UnitTests;

public sealed class ProductionBootstrapAndSmtpTests
{
    [Fact]
    public void EmailOptions_ResolvePasswordAndValidate_FailsClosedInProductionOnInsecureConfig()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-smtp-ut-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var passFile = Path.Combine(tempDir, "smtp.pass");
            File.WriteAllText(passFile, "SmtpRelaySecret!2026\n");

            var devOpts = new EmailOptions
            {
                Mode = "LogOnly",
                PasswordFilePath = passFile,
            };
            devOpts.Validate(isProduction: false);
            Assert.Equal("SmtpRelaySecret!2026", devOpts.ResolvePassword());

            // Production rechaza LogOnly, Ssl deshabilitado, host vacio, puerto invalido y traversal '..'
            Assert.Throws<InvalidOperationException>(() =>
                new EmailOptions { Mode = "LogOnly" }.Validate(isProduction: true));

            Assert.Throws<InvalidOperationException>(() =>
                new EmailOptions
                {
                    Mode = "Smtp",
                    SmtpHost = "",
                    FromAddress = "no-reply@vital.demo",
                    SmtpPort = 587,
                    EnableSsl = true,
                }.Validate(isProduction: true));

            Assert.Throws<InvalidOperationException>(() =>
                new EmailOptions
                {
                    Mode = "Smtp",
                    SmtpHost = "smtp.vital.internal",
                    FromAddress = "no-reply@vital.demo",
                    SmtpPort = 0,
                    EnableSsl = true,
                }.Validate(isProduction: true));

            Assert.Throws<InvalidOperationException>(() =>
                new EmailOptions
                {
                    Mode = "Smtp",
                    SmtpHost = "smtp.vital.internal",
                    FromAddress = "no-reply@vital.demo",
                    SmtpPort = 587,
                    EnableSsl = false,
                }.Validate(isProduction: true));

            Assert.Throws<InvalidOperationException>(() =>
                new EmailOptions { PasswordFilePath = "../escape.pass" }.Validate(isProduction: false));

            Assert.Throws<InvalidOperationException>(() =>
                new EmailOptions { PasswordFilePath = Path.Combine(tempDir, "missing.pass") }.Validate(isProduction: false));

            var prodValid = new EmailOptions
            {
                Mode = "Smtp",
                SmtpHost = "smtp.vital.internal",
                FromAddress = "no-reply@vital.demo",
                SmtpPort = 587,
                EnableSsl = true,
                PasswordFilePath = passFile,
            };
            prodValid.Validate(isProduction: true);
            Assert.Equal("SmtpRelaySecret!2026", prodValid.ResolvePassword());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SuperAdminBootstrapOptions_EnforcesExternalPasswordFileAndPasswordPolicy()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-boot-ut-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var weakFile = Path.Combine(tempDir, "weak.pass");
            var strongFile = Path.Combine(tempDir, "strong.pass");
            File.WriteAllText(weakFile, "weakpass\n");
            File.WriteAllText(strongFile, "SuperAdminProd!2026\n");

            Assert.Throws<InvalidOperationException>(() => new SuperAdminBootstrapOptions
            {
                Enabled = true,
                Email = "not-an-email",
                FullName = "Root",
                PasswordFilePath = strongFile,
            }.ValidateAndReadPassword());

            Assert.Throws<InvalidOperationException>(() => new SuperAdminBootstrapOptions
            {
                Enabled = true,
                Email = "root@vital.prod",
                FullName = " ",
                PasswordFilePath = strongFile,
            }.ValidateAndReadPassword());

            Assert.Throws<InvalidOperationException>(() => new SuperAdminBootstrapOptions
            {
                Enabled = true,
                Email = "root@vital.prod",
                FullName = "Root",
                PasswordFilePath = "../secret.pass",
            }.ValidateAndReadPassword());

            Assert.Throws<InvalidOperationException>(() => new SuperAdminBootstrapOptions
            {
                Enabled = true,
                Email = "root@vital.prod",
                FullName = "Root",
                PasswordFilePath = Path.Combine(tempDir, "missing.pass"),
            }.ValidateAndReadPassword());

            Assert.Throws<InvalidOperationException>(() => new SuperAdminBootstrapOptions
            {
                Enabled = true,
                Email = "root@vital.prod",
                FullName = "Root",
                PasswordFilePath = weakFile,
            }.ValidateAndReadPassword());

            var valid = new SuperAdminBootstrapOptions
            {
                Enabled = true,
                Email = "root@vital.prod",
                FullName = "Root Vital",
                PasswordFilePath = strongFile,
            };
            Assert.Equal("SuperAdminProd!2026", valid.ValidateAndReadPassword());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void PlatformOptions_ResolveInternalServiceKey_SupportsFileAndRejectsTraversal()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-plat-ut-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var keyFile = Path.Combine(tempDir, "platform.key");
            File.WriteAllText(keyFile, "  PlatformKeyFromFile_AtLeast32Bytes! \n");

            var fromFile = new PlatformOptions { InternalServiceKeyFilePath = keyFile };
            Assert.Equal("PlatformKeyFromFile_AtLeast32Bytes!", fromFile.ResolveInternalServiceKey());

            var fromInline = new PlatformOptions { InternalServiceKey = " InlineKey_16Bytes+ " };
            Assert.Equal("InlineKey_16Bytes+", fromInline.ResolveInternalServiceKey());

            Assert.Throws<InvalidOperationException>(() =>
                new PlatformOptions { InternalServiceKeyFilePath = "../platform.key" }.ResolveInternalServiceKey());

            Assert.Throws<InvalidOperationException>(() =>
                new PlatformOptions { InternalServiceKeyFilePath = Path.Combine(tempDir, "missing.key") }.ResolveInternalServiceKey());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void GlobalDatabaseOptions_EnforcesVerifyFullAndSupportsExternalConnectionFile()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-gdb-ut-{Guid.NewGuid():N}");
        var trustDir = Path.Combine(tempDir, "trust");
        Directory.CreateDirectory(trustDir);

        try
        {
            var caPath = Path.Combine(trustDir, "ca.crt");
            var evilCaPath = Path.Combine(tempDir, "evil.crt");
            using (var rsa = RSA.Create(2048))
            {
                var req = new CertificateRequest("CN=global-pg-ca", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                var now = DateTimeOffset.UtcNow;
                using var cert = req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(5));
                File.WriteAllText(caPath, cert.ExportCertificatePem());
                File.WriteAllText(evilCaPath, cert.ExportCertificatePem());
            }

            var csFile = Path.Combine(tempDir, "global.connection");
            File.WriteAllText(csFile, "Host=pg-global.internal;Port=5432;Database=identity_global;Username=identity_owner;Password=Pass1!;SslMode=Require\n");

            var tenantOpts = new TenantDatabasesOptions
            {
                TrustDirectory = trustDir,
                CommonCaFileName = "ca.crt",
            };

            var emptyCfg = new ConfigurationBuilder().Build();

            // VerifyFull desde archivo externo en Production
            var prodOpts = new GlobalDatabaseOptions
            {
                ConnectionStringFilePath = csFile,
                TrustDirectory = trustDir,
                CaFileName = "ca.crt",
            };
            var verifiedCs = prodOpts.ResolveAndValidateConnectionString(emptyCfg, tenantOpts, isProduction: true);
            Assert.Contains("VerifyFull", verifiedCs, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("ca.crt", verifiedCs, StringComparison.Ordinal);

            // Desarrollo local con RequireVerifyFull=false preserva comportamiento local
            var devCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:IdentityGlobalDb"] = "Host=localhost;Port=5432;Database=global;Username=u;Password=p",
                })
                .Build();
            var devCs = new GlobalDatabaseOptions { RequireVerifyFull = false }
                .ResolveAndValidateConnectionString(devCfg, tenantOpts, isProduction: false);
            Assert.Contains("Host=localhost", devCs, StringComparison.Ordinal);

            // Production rechaza SslMode=Disable, TrustServerCertificate=true, RootCertificate arbitrario y traversal
            var downgradeCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:IdentityGlobalDb"] = "Host=pg-global;Port=5432;Database=g;Username=u;Password=p;SslMode=Disable",
                })
                .Build();
            Assert.Throws<InvalidOperationException>(() =>
                new GlobalDatabaseOptions { TrustDirectory = trustDir }.ResolveAndValidateConnectionString(downgradeCfg, tenantOpts, isProduction: true));

            var trustServerCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:IdentityGlobalDb"] = "Host=pg-global;Port=5432;Database=g;Username=u;Password=p;SslMode=Require;Trust Server Certificate=true",
                })
                .Build();
            Assert.Throws<InvalidOperationException>(() =>
                new GlobalDatabaseOptions { TrustDirectory = trustDir }.ResolveAndValidateConnectionString(trustServerCfg, tenantOpts, isProduction: true));

            var untrustedCaCfg = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:IdentityGlobalDb"] = $"Host=pg-global;Port=5432;Database=g;Username=u;Password=p;SslMode=VerifyFull;Root Certificate={evilCaPath}",
                })
                .Build();
            Assert.Throws<InvalidOperationException>(() =>
                new GlobalDatabaseOptions { TrustDirectory = trustDir }.ResolveAndValidateConnectionString(untrustedCaCfg, tenantOpts, isProduction: true));

            Assert.Throws<InvalidOperationException>(() =>
                new GlobalDatabaseOptions { ConnectionStringFilePath = "../global.connection" }.ResolveAndValidateConnectionString(emptyCfg, tenantOpts, isProduction: false));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }
}
