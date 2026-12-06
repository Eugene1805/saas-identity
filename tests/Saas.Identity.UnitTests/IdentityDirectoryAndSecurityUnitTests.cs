using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Grpc.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Saas.Identity.Api.Grpc;
using Saas.Identity.Application.Ports;
using Saas.Identity.Application.UseCases.Directory;
using Saas.Identity.Domain.Entities;
using Saas.Identity.Domain.Policies;
using Saas.Identity.Domain.ValueObjects;
using Saas.Identity.Infrastructure.Persistence.Tenancy;
using Saas.Identity.Infrastructure.Platform;

namespace Saas.Identity.UnitTests;

public sealed class IdentityDirectoryAndSecurityUnitTests
{
    [Theory]
    [InlineData(OrgRole.ESPECIALISTA, true)]
    [InlineData(OrgRole.AUXILIAR, false)]
    [InlineData(OrgRole.ADMIN_CLINICA, false)]
    [InlineData(OrgRole.SUPER_ADMIN, false)]
    public void StudyUploadPermission_IsGrantedOnlyToSpecialistsWhenRequested(OrgRole role, bool expected)
    {
        var requested = StaffPermissions.None with { CanUploadStudies = true };
        Assert.Equal(expected, StaffManagementPolicy.SanitizePermissionsForRole(role, requested).CanUploadStudies);
        Assert.False(StaffManagementPolicy.SanitizePermissionsForRole(role, StaffPermissions.None).CanUploadStudies);
    }

    private static readonly Guid TenantA = Guid.Parse("10000000-0000-0000-0000-0000000000a1");
    private static readonly Guid TenantB = Guid.Parse("10000000-0000-0000-0000-0000000000b2");

    private sealed class StaticTenantDbOptionsMonitor(TenantDatabasesOptions value)
        : IOptionsMonitor<TenantDatabasesOptions>
    {
        public TenantDatabasesOptions CurrentValue => value;
        public TenantDatabasesOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<TenantDatabasesOptions, string?> listener) => null;
    }

    private sealed class UnavailableAccountRepo : IAccountRepository
    {
        public Task<IdentityAccount?> FindByIdAsync(IdentityStoreScope scope, Guid accountId, CancellationToken cancellationToken = default) =>
            throw new TenantDatabaseUnavailableException(scope.TenantId ?? Guid.Empty, "TENANT_DATABASE_UNAVAILABLE", "DB down");

        public Task<IReadOnlyList<IdentityAccount>> FindByIdsInTenantAsync(Guid tenantId, IReadOnlyCollection<Guid> accountIds, CancellationToken cancellationToken = default) =>
            throw new TenantDatabaseUnavailableException(tenantId, "TENANT_DATABASE_UNAVAILABLE", "DB down");

        public Task<IdentityAccount?> FindByClinicEmailAsync(Guid tenantId, string normalizedEmail, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<IdentityAccount?> FindPlatformByEmailAsync(string normalizedEmail, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<IReadOnlyList<IdentityAccount>> ListByTenantAsync(Guid tenantId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<IReadOnlyDictionary<Guid, IReadOnlyList<RoleAuditEntry>>> ListRoleAuditByTenantAsync(Guid tenantId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<IReadOnlyList<RoleAuditEntry>> ListRoleAuditForAccountAsync(Guid tenantId, Guid accountId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<int> CountActiveByTenantAsync(Guid tenantId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<int> CountActiveAdminsByTenantAsync(Guid tenantId, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task AddAsync(IdentityStoreScope scope, IdentityAccount account, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task UpdateAsync(IdentityStoreScope scope, IdentityAccount account, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task UpdateWithRoleAuditAsync(Guid tenantId, IdentityAccount account, RoleAuditEntry auditEntry, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    }

    [Fact]
    public async Task GetAccountAuthorizationContext_ReturnsValidContext_AndFiltersEffectiveAuxiliaryLinksWithoutMutating()
    {
        var repo = new InMemoryAccountRepo();
        var activeSpecId = Guid.NewGuid();
        var inactiveSpecId = Guid.NewGuid();
        var demotedSpecId = Guid.NewGuid();
        var otherTenantSpecId = Guid.NewGuid();
        var auxId = Guid.NewGuid();

        repo.Seed(IdentityAccount.Create(
            activeSpecId, TenantA, "Dra. Activa", "act@a.demo", "hash",
            OrgRole.ESPECIALISTA, true, "Cardiología",
            new ProfessionalAttribution("CED-100", "Cardióloga", "2026-11-29T10:00:00-06:00"),
            new StaffPermissions(true, true, false, false), null, DateTimeOffset.UtcNow));

        repo.Seed(IdentityAccount.Create(
            inactiveSpecId, TenantA, "Dr. Inactivo", "inact@a.demo", "hash",
            OrgRole.ESPECIALISTA, false, "Pediatría", null,
            new StaffPermissions(false, false, false, false), null, DateTimeOffset.UtcNow));

        // Cuenta que antes era especialista pero cambió a ADMIN_CLINICA
        repo.Seed(IdentityAccount.Create(
            demotedSpecId, TenantA, "Ex Especialista", "dem@a.demo", "hash",
            OrgRole.ADMIN_CLINICA, true, null, null,
            StaffPermissions.ForAdminClinica(), null, DateTimeOffset.UtcNow));

        repo.Seed(IdentityAccount.Create(
            otherTenantSpecId, TenantB, "Dra. Otro Tenant", "other@b.demo", "hash",
            OrgRole.ESPECIALISTA, true, "Dermatología", null,
            new StaffPermissions(false, true, false, false), null, DateTimeOffset.UtcNow));

        var aux = IdentityAccount.Create(
            auxId, TenantA, "Auxiliar A", "aux@a.demo", "hash",
            OrgRole.AUXILIAR, true, null, null,
            new StaffPermissions(false, true, true, true),
            [activeSpecId, inactiveSpecId, demotedSpecId, otherTenantSpecId],
            DateTimeOffset.UtcNow,
            mustChangePassword: true);
        repo.Seed(aux);

        var useCase = new GetAccountAuthorizationContextUseCase(repo);

        // Consulta válida de auxiliar con contraseña temporal y vínculos mixtos
        var auxResult = await useCase.ExecuteAsync(TenantA, auxId);
        Assert.True(auxResult.IsSuccess);
        Assert.True(auxResult.Value.Active);
        Assert.True(auxResult.Value.MustChangePassword);
        Assert.Equal(OrgRole.AUXILIAR, auxResult.Value.Role);
        Assert.True(auxResult.Value.Permissions.CanRegisterPatients);
        Assert.True(auxResult.Value.Permissions.CanAssignInitialPrimary);
        Assert.True(auxResult.Value.Permissions.CanUploadStudies);
        Assert.False(auxResult.Value.Permissions.CanPrescribe);
        Assert.Equal([activeSpecId], auxResult.Value.LinkedSpecialistIds);
        // No debe modificar ni eliminar las vinculaciones originales almacenadas
        Assert.Equal(4, aux.LinkedSpecialistIds.Count);

        // Consulta válida de especialista con atribución
        var specResult = await useCase.ExecuteAsync(TenantA, activeSpecId);
        Assert.True(specResult.IsSuccess);
        Assert.Equal(OrgRole.ESPECIALISTA, specResult.Value.Role);
        Assert.NotNull(specResult.Value.ProfessionalAttribution);
        Assert.Equal("CED-100", specResult.Value.ProfessionalAttribution!.LicenseCode);
        Assert.Empty(specResult.Value.LinkedSpecialistIds);

        // Cuenta desactivada
        var disabledResult = await useCase.ExecuteAsync(TenantA, inactiveSpecId);
        Assert.True(disabledResult.IsSuccess);
        Assert.False(disabledResult.Value.Active);

        // Aislamiento: cuenta de Tenant B consultada en Tenant A -> NotFound
        var crossTenant = await useCase.ExecuteAsync(TenantA, otherTenantSpecId);
        Assert.True(crossTenant.IsFailure);
        Assert.Equal(DirectoryErrors.AccountNotFound.Code, crossTenant.Error.Code);

        // Base global (SuperAdmin) nunca consultada
        var superAdminId = Guid.NewGuid();
        repo.Seed(IdentityAccount.Create(
            superAdminId, null, "Super Admin", "sa@vital.demo", "hash",
            OrgRole.SUPER_ADMIN, true, null, null, StaffPermissions.None, null, DateTimeOffset.UtcNow));
        var globalRes = await useCase.ExecuteAsync(TenantA, superAdminId);
        Assert.True(globalRes.IsFailure);
        Assert.Equal(DirectoryErrors.AccountNotFound.Code, globalRes.Error.Code);

        // Solicitud inválida
        var emptyTenant = await useCase.ExecuteAsync(Guid.Empty, auxId);
        Assert.True(emptyTenant.IsFailure);
        Assert.Equal(DirectoryErrors.InvalidArgument.Code, emptyTenant.Error.Code);

        // Indisponibilidad -> fail-closed
        var unavailableUseCase = new GetAccountAuthorizationContextUseCase(new UnavailableAccountRepo());
        var unavailRes = await unavailableUseCase.ExecuteAsync(TenantA, auxId);
        Assert.True(unavailRes.IsFailure);
        Assert.Equal(DirectoryErrors.DependencyUnavailable.Code, unavailRes.Error.Code);
    }

    [Fact]
    public async Task GetSpecialist_DistinguishesActiveInactiveIncompatibleRoleAndMissing()
    {
        var repo = new InMemoryAccountRepo();
        var activeSpecId = Guid.NewGuid();
        var inactiveSpecId = Guid.NewGuid();
        var adminId = Guid.NewGuid();

        repo.Seed(IdentityAccount.Create(
            activeSpecId, TenantA, "Dra. Activa", "act@a.demo", "hash",
            OrgRole.ESPECIALISTA, true, "Cardiología",
            new ProfessionalAttribution("CED-200", "Cardióloga", "2026-11-29T10:00:00-06:00"),
            new StaffPermissions(true, false, false, false), null, DateTimeOffset.UtcNow));

        repo.Seed(IdentityAccount.Create(
            inactiveSpecId, TenantA, "Dr. Inactivo", "inact@a.demo", "hash",
            OrgRole.ESPECIALISTA, false, "Pediatría", null,
            new StaffPermissions(false, false, false, false), null, DateTimeOffset.UtcNow));

        repo.Seed(IdentityAccount.Create(
            adminId, TenantA, "Admin Clínica", "admin@a.demo", "hash",
            OrgRole.ADMIN_CLINICA, true, null, null,
            StaffPermissions.ForAdminClinica(), null, DateTimeOffset.UtcNow));

        var useCase = new GetSpecialistUseCase(repo);

        var active = await useCase.ExecuteAsync(TenantA, activeSpecId);
        Assert.True(active.IsSuccess);
        Assert.True(active.Value.Active);
        Assert.Equal("Dra. Activa", active.Value.FullName);
        Assert.Equal("Cardiología", active.Value.Specialty);
        Assert.True(active.Value.CanPrescribe);

        var inactive = await useCase.ExecuteAsync(TenantA, inactiveSpecId);
        Assert.True(inactive.IsSuccess);
        Assert.False(inactive.Value.Active);
        Assert.Equal("Dr. Inactivo", inactive.Value.FullName);

        var incompatible = await useCase.ExecuteAsync(TenantA, adminId);
        Assert.True(incompatible.IsFailure);
        Assert.Equal(DirectoryErrors.RoleIncompatible.Code, incompatible.Error.Code);

        var missing = await useCase.ExecuteAsync(TenantA, Guid.NewGuid());
        Assert.True(missing.IsFailure);
        Assert.Equal(DirectoryErrors.AccountNotFound.Code, missing.Error.Code);
    }

    [Fact]
    public void InternalGrpcOptionsAndAuthenticator_EnforceCredentialSeparationAndRejectDuplicatesOrInsecureConfig()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-auth-unit-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var certPath = Path.Combine(tempDir, "tls.crt");
            var keyPath = Path.Combine(tempDir, "tls.key");
            CreateSelfSignedCert(certPath, keyPath, "localhost");

            var provKey = "ProvisioningKey_AtLeast32BytesLong!!";
            var platformDirKey = "PlatformDirectoryKey_32BytesLong!!";
            var clinicalDirKey = "ClinicalDirectoryKey_32BytesLong!!";

            // Rechaza RequireTls=false fuera de Development
            Assert.Throws<InvalidOperationException>(() => new InternalGrpcOptions
            {
                RequireTls = false,
                ProvisioningApiKey = provKey,
            }.ValidateAndLoadMaterial(allowInsecureTransport: false));

            // Rechaza compartir clave entre aprovisionamiento y directorio
            Assert.Throws<InvalidOperationException>(() => new InternalGrpcOptions
            {
                RequireTls = true,
                ServerCertificatePath = certPath,
                ServerPrivateKeyPath = keyPath,
                ProvisioningApiKey = provKey,
                DirectoryConsumerKeys = new Dictionary<string, string> { ["Clinical"] = provKey },
            }.ValidateAndLoadMaterial(allowInsecureTransport: false));

            using var material = new InternalGrpcOptions
            {
                RequireTls = true,
                ServerCertificatePath = certPath,
                ServerPrivateKeyPath = keyPath,
                ProvisioningApiKey = provKey,
                DirectoryConsumerKeys = new Dictionary<string, string>
                {
                    ["Platform"] = platformDirKey,
                    ["Clinical"] = clinicalDirKey,
                },
            }.ValidateAndLoadMaterial(allowInsecureTransport: false);

            var authenticator = new InternalServiceKeyAuthenticator(material);
            var logger = NullLogger.Instance;

            // Provisioning acepta solo su clave; rechaza claves de directorio y duplicados
            authenticator.EnsureProvisioningAuthenticated(
                new Metadata { { "x-internal-service-key", provKey } }, logger, "Prov");
            Assert.Equal(StatusCode.Unauthenticated, Assert.Throws<RpcException>(() =>
                authenticator.EnsureProvisioningAuthenticated(
                    new Metadata { { "x-internal-service-key", clinicalDirKey } }, logger, "Prov")).StatusCode);
            Assert.Equal(StatusCode.Unauthenticated, Assert.Throws<RpcException>(() =>
                authenticator.EnsureProvisioningAuthenticated(
                    new Metadata
                    {
                        { "x-internal-service-key", provKey },
                        { "x-internal-service-key", provKey },
                    }, logger, "Prov")).StatusCode);

            // Directory acepta Platform y Clinical; rechaza provisioning key, ausente, inválida y duplicada
            Assert.Equal("Platform", authenticator.EnsureDirectoryAuthenticated(
                new Metadata { { "x-internal-service-key", platformDirKey } }, logger, "Dir"));
            Assert.Equal("Clinical", authenticator.EnsureDirectoryAuthenticated(
                new Metadata { { "x-internal-service-key", clinicalDirKey } }, logger, "Dir"));
            Assert.Equal(StatusCode.Unauthenticated, Assert.Throws<RpcException>(() =>
                authenticator.EnsureDirectoryAuthenticated(
                    new Metadata { { "x-internal-service-key", provKey } }, logger, "Dir")).StatusCode);
            Assert.Equal(StatusCode.Unauthenticated, Assert.Throws<RpcException>(() =>
                authenticator.EnsureDirectoryAuthenticated(null, logger, "Dir")).StatusCode);
            Assert.Equal(StatusCode.Unauthenticated, Assert.Throws<RpcException>(() =>
                authenticator.EnsureDirectoryAuthenticated(
                    new Metadata
                    {
                        { "x-internal-service-key", clinicalDirKey },
                        { "x-internal-service-key", clinicalDirKey },
                    }, logger, "Dir")).StatusCode);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void TenantConnectionResolver_EnforcesVerifyFullControlledCaLegacyScopeAndDestinationPolicy()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-pg-trust-{Guid.NewGuid():N}");
        var secretsDir = Path.Combine(tempDir, "secrets");
        var trustDir = Path.Combine(tempDir, "trust");
        Directory.CreateDirectory(secretsDir);
        Directory.CreateDirectory(trustDir);

        try
        {
            var commonCa = Path.Combine(trustDir, "ca.crt");
            var legacyCa = Path.Combine(trustDir, "legacy-lab-ca.crt");
            var evilCa = Path.Combine(tempDir, "attacker.crt");
            CreateSelfSignedCert(commonCa, Path.Combine(tempDir, "c.key"), "common-pg-ca");
            CreateSelfSignedCert(legacyCa, Path.Combine(tempDir, "l.key"), "legacy-pg-ca");
            CreateSelfSignedCert(evilCa, Path.Combine(tempDir, "e.key"), "evil-pg-ca");

            var tenant1 = Guid.Parse("10000000-0000-7000-8000-000000000001");
            var tenant2 = Guid.Parse("20000000-0000-7000-8000-000000000002");
            var host1 = $"pg-{tenant1:N}-rw.saas-tenant-databases.svc";
            var host2 = $"pg-{tenant2:N}-rw.saas-tenant-databases.svc";

            File.WriteAllText(
                Path.Combine(secretsDir, $"{tenant1:D}.connection"),
                $"Host={host1};Port=5432;Database=identity;Username=identity_owner;Password=SynthPass1;SslMode=Require");
            File.WriteAllText(
                Path.Combine(secretsDir, $"{tenant2:D}.connection"),
                $"Host={host2};Port=5432;Database=identity;Username=identity_owner;Password=SynthPass2;SslMode=Require");

            var resolver = new TenantConnectionResolver(new StaticTenantDbOptionsMonitor(new TenantDatabasesOptions
            {
                SecretsDirectory = secretsDir,
                RequireVerifyFull = true,
                TrustDirectory = trustDir,
                EnforceDestinationPolicy = true,
                LegacyLabException = new TenantLegacyTlsExceptionOptions
                {
                    Enabled = true,
                    TenantId = tenant1,
                    ExpectedHost = host1,
                    CaFileName = "legacy-lab-ca.crt",
                },
            }));

            // Tenant1 usa legacy CA; Tenant2 usa common CA
            Assert.True(resolver.TryResolveConnectionString(tenant1, out var cs1));
            Assert.Contains("VerifyFull", cs1, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("legacy-lab-ca.crt", cs1, StringComparison.Ordinal);

            Assert.True(resolver.TryResolveConnectionString(tenant2, out var cs2));
            Assert.Contains("VerifyFull", cs2, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("ca.crt", cs2, StringComparison.Ordinal);

            // Rechaza SslMode=Disable
            File.WriteAllText(
                Path.Combine(secretsDir, $"{tenant2:D}.connection"),
                $"Host={host2};Port=5432;Database=identity;Username=identity_owner;Password=SynthPass2;SslMode=Disable");
            Assert.False(resolver.TryResolveConnectionString(tenant2, out _));

            // Rechaza RootCertificate arbitrario embebido en DSN
            File.WriteAllText(
                Path.Combine(secretsDir, $"{tenant2:D}.connection"),
                $"Host={host2};Port=5432;Database=identity;Username=identity_owner;Password=SynthPass2;SslMode=VerifyFull;RootCertificate={evilCa}");
            Assert.False(resolver.TryResolveConnectionString(tenant2, out _));

            // Rechaza host/base/propietario ajenos
            File.WriteAllText(
                Path.Combine(secretsDir, $"{tenant2:D}.connection"),
                $"Host={host1};Port=5432;Database=identity;Username=identity_owner;Password=SynthPass2;SslMode=Require");
            Assert.False(resolver.TryResolveConnectionString(tenant2, out _));

            File.WriteAllText(
                Path.Combine(secretsDir, $"{tenant2:D}.connection"),
                $"Host={host2};Port=5432;Database=clinical;Username=clinical_owner;Password=SynthPass2;SslMode=Require");
            Assert.False(resolver.TryResolveConnectionString(tenant2, out _));

            // Sin fallback a legacy CA cuando falta ca.crt
            File.WriteAllText(
                Path.Combine(secretsDir, $"{tenant2:D}.connection"),
                $"Host={host2};Port=5432;Database=identity;Username=identity_owner;Password=SynthPass2;SslMode=Require");
            File.Delete(commonCa);
            Assert.False(resolver.TryResolveConnectionString(tenant2, out _));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void GrpcTlsChannelFactory_RejectsHttpAndValidatesCaAndHostname()
    {
        Assert.Throws<InvalidOperationException>(() =>
            GrpcTlsChannelFactory.CreateChannel("http://platform-api:8092", null, NullLogger.Instance));

        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-chan-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var ca1Path = Path.Combine(tempDir, "ca1.crt");
            var ca2Path = Path.Combine(tempDir, "ca2.crt");
            var leafPath = Path.Combine(tempDir, "leaf.crt");
            CreateSignedCertWithCa(ca1Path, leafPath, "platform-api");
            CreateSelfSignedCert(ca2Path, Path.Combine(tempDir, "ca2.key"), "other-ca");

            var ca1 = new X509Certificate2Collection();
            ca1.ImportFromPemFile(ca1Path);
            var ca2 = new X509Certificate2Collection();
            ca2.ImportFromPemFile(ca2Path);
            using var leaf = X509CertificateLoader.LoadCertificateFromFile(leafPath);

            Assert.True(GrpcTlsChannelFactory.ValidateServerCertificate(leaf, null, System.Net.Security.SslPolicyErrors.None, ca1, "platform-api"));
            Assert.False(GrpcTlsChannelFactory.ValidateServerCertificate(leaf, null, System.Net.Security.SslPolicyErrors.None, ca2, "platform-api"));
            Assert.False(GrpcTlsChannelFactory.ValidateServerCertificate(leaf, null, System.Net.Security.SslPolicyErrors.None, ca1, "wrong-host.internal"));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static void CreateSelfSignedCert(string certPath, string keyPath, string cn)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var cert = req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(2));
        File.WriteAllText(certPath, cert.ExportCertificatePem());
        File.WriteAllText(keyPath, rsa.ExportPkcs8PrivateKeyPem());
    }

    private static void CreateSignedCertWithCa(string caPath, string leafPath, string dnsName)
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=test-ca", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var now = DateTimeOffset.UtcNow;
        using var ca = caReq.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(5));
        File.WriteAllText(caPath, ca.ExportCertificatePem());

        using var leafKey = RSA.Create(2048);
        var leafReq = new CertificateRequest($"CN={dnsName}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        leafReq.CertificateExtensions.Add(san.Build());
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var leaf = leafReq.Create(ca, now.AddMinutes(-5), now.AddDays(2), serial);
        File.WriteAllText(leafPath, leaf.ExportCertificatePem());
    }
}
