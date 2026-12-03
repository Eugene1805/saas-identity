using System.Net;
using System.Net.Http.Json;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Saas.Contracts.IdentityDirectory.V1;
using Saas.Contracts.PlatformIdentity.V1;
using Saas.Identity.Domain.ValueObjects;
using Saas.Identity.Infrastructure;
using Saas.Identity.Infrastructure.Persistence;
using Saas.Identity.Infrastructure.Persistence.Tenancy;

namespace Saas.Identity.IntegrationTests;

[Collection(IdentityPostgresIntegrationCollection.CollectionName)]
public sealed class TenantFirstBindingAndBootstrapIntegrationTests(MultiPostgresFixture fixture)
    : IClassFixture<MultiPostgresFixture>
{
    [Fact]
    public async Task EfCoreModels_HaveNoPendingModelChanges()
    {
        var globalOptions = new DbContextOptionsBuilder<GlobalIdentityDbContext>()
            .UseNpgsql(
                fixture.GlobalDbConnectionString,
                npgsql => npgsql.MigrationsHistoryTable("__EFMigrationsHistory", "identity"))
            .Options;
        await using var globalDb = new GlobalIdentityDbContext(globalOptions);
        Assert.False(globalDb.Database.HasPendingModelChanges());

        var tenantOptions = new DbContextOptionsBuilder<TenantIdentityDbContext>()
            .UseNpgsql(
                fixture.TenantADbConnectionString,
                npgsql => npgsql.MigrationsHistoryTable("__EFMigrationsHistory", "identity"))
            .Options;
        await using var tenantDb = new TenantIdentityDbContext(tenantOptions);
        Assert.False(tenantDb.Database.HasPendingModelChanges());
    }

    [Fact]
    public async Task FirstBinding_EnforcesAtomicMetadata_RejectsForeignPartialAndCrossTenantDbReuse()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-bind-it-{Guid.NewGuid():N}");
        var trustDir = Path.Combine(tempDir, "trust");
        Directory.CreateDirectory(trustDir);

        try
        {
            var (caCert, caKey) = TlsTestPkiHelper.CreateCertificateAuthority("CN=vital-binding-it-ca");
            try
            {
                var commonCaPath = Path.Combine(trustDir, "ca.crt");
                File.WriteAllText(commonCaPath, caCert.ExportCertificatePem());

                var (pgCertPem, pgKeyPem) = TlsTestPkiHelper.CreateSignedServerCertificate(
                    "localhost",
                    caCert,
                    caKey,
                    ["localhost", "host.docker.internal"],
                    [IPAddress.Loopback]);

                var (grpcCertPem, grpcKeyPem) = TlsTestPkiHelper.CreateSignedServerCertificate(
                    "localhost",
                    caCert,
                    caKey,
                    ["localhost"],
                    [IPAddress.Loopback]);
                var grpcCertPath = Path.Combine(tempDir, "grpc-server.crt");
                var grpcKeyPath = Path.Combine(tempDir, "grpc-server.key");
                TlsTestPkiHelper.WriteAsciiFile(grpcCertPath, grpcCertPem);
                TlsTestPkiHelper.WriteAsciiFile(grpcKeyPath, grpcKeyPem);

                await using var pgValid = TlsTestPkiHelper.BuildTlsPostgresContainer("id_valid", "id_u", "PassValid1!", pgCertPem, pgKeyPem);
                await using var pgForeign = TlsTestPkiHelper.BuildTlsPostgresContainer("id_foreign", "id_u", "PassForeign1!", pgCertPem, pgKeyPem);
                await using var pgPartial = TlsTestPkiHelper.BuildTlsPostgresContainer("id_partial", "id_u", "PassPartial1!", pgCertPem, pgKeyPem);

                await Task.WhenAll(pgValid.StartAsync(), pgForeign.StartAsync(), pgPartial.StartAsync());

                var foreignVerifyCs = TlsTestPkiHelper.BuildVerifyFullConnectionString(
                    pgForeign.Hostname, pgForeign.GetMappedPublicPort(5432), "id_foreign", "id_u", "PassForeign1!", commonCaPath);
                await using (var conn = new Npgsql.NpgsqlConnection(foreignVerifyCs))
                {
                    await conn.OpenAsync();
                    await using var cmd = new Npgsql.NpgsqlCommand("CREATE TABLE public.unrelated_table(id int primary key);", conn);
                    await cmd.ExecuteNonQueryAsync();
                }

                var partialVerifyCs = TlsTestPkiHelper.BuildVerifyFullConnectionString(
                    pgPartial.Hostname, pgPartial.GetMappedPublicPort(5432), "id_partial", "id_u", "PassPartial1!", commonCaPath);
                await using (var conn = new Npgsql.NpgsqlConnection(partialVerifyCs))
                {
                    await conn.OpenAsync();
                    await using var cmd = new Npgsql.NpgsqlCommand(
                        "CREATE SCHEMA IF NOT EXISTS identity; CREATE TABLE identity.accounts(id uuid primary key);",
                        conn);
                    await cmd.ExecuteNonQueryAsync();
                }

                var tenantValidId = Guid.Parse("10000000-0000-0000-0000-0000000000e3");
                var tenantForeignId = Guid.Parse("10000000-0000-0000-0000-0000000000e4");
                var tenantPartialId = Guid.Parse("10000000-0000-0000-0000-0000000000e5");
                var tenantCrossId = Guid.Parse("10000000-0000-0000-0000-0000000000e8");

                var validRequireCs = TlsTestPkiHelper.BuildRequireConnectionString(
                    pgValid.Hostname, pgValid.GetMappedPublicPort(5432), "id_valid", "id_u", "PassValid1!");

                var overrides = new Dictionary<string, string?>
                {
                    ["InternalGrpc:ServerCertificatePath"] = grpcCertPath,
                    ["InternalGrpc:ServerPrivateKeyPath"] = grpcKeyPath,
                    ["TenantDatabases:RequireVerifyFull"] = "true",
                    ["TenantDatabases:TrustDirectory"] = trustDir,
                    ["TenantDatabases:CommonCaFileName"] = "ca.crt",
                    [$"TenantDatabases:Connections:{tenantValidId}"] = validRequireCs,
                    [$"TenantDatabases:Connections:{tenantForeignId}"] = TlsTestPkiHelper.BuildRequireConnectionString(
                        pgForeign.Hostname, pgForeign.GetMappedPublicPort(5432), "id_foreign", "id_u", "PassForeign1!"),
                    [$"TenantDatabases:Connections:{tenantPartialId}"] = TlsTestPkiHelper.BuildRequireConnectionString(
                        pgPartial.Hostname, pgPartial.GetMappedPublicPort(5432), "id_partial", "id_u", "PassPartial1!"),
                    [$"TenantDatabases:Connections:{tenantCrossId}"] = validRequireCs,
                    ["Platform:Tenants:4:TenantId"] = tenantCrossId.ToString("D"),
                    ["Platform:Tenants:4:Slug"] = "clinica-cruzada",
                    ["Platform:Tenants:4:Name"] = "Clinica Cruzada",
                    ["Platform:Tenants:4:State"] = "ACTIVA",
                    ["Platform:Tenants:4:MaxActiveAccounts"] = "5",
                };

                await using var factory = fixture.CreateFactory(configOverrides: overrides);
                var client = factory.CreateDefaultClient();
                using var channel = GrpcChannel.ForAddress(
                    new Uri("https://localhost"),
                    new GrpcChannelOptions { HttpClient = client });
                var provClient = new IdentityProvisioningService.IdentityProvisioningServiceClient(channel);
                var dirClient = new IdentityDirectoryService.IdentityDirectoryServiceClient(channel);
                var provHeaders = new Metadata { { "x-internal-service-key", MultiPostgresFixture.InternalGrpcKey } };
                var dirHeaders = new Metadata { { "x-internal-service-key", MultiPostgresFixture.ClinicalDirectoryKey } };

                static ProvisionInitialClinicAdminRequest MakeReq(Guid tid, string slug) => new()
                {
                    TenantId = tid.ToString("D"),
                    ProvisioningRequestId = $"prov-{tid:N}",
                    ClinicSlug = slug,
                    ClinicName = slug,
                    AdminFullName = "Admin Test",
                    AdminEmail = $"admin@{slug}.vital.demo",
                };

                // 1. Vinculacion inicial atomica exitosa en tenantValidId
                var ok = await provClient.ProvisionInitialClinicAdminAsync(MakeReq(tenantValidId, "valid"), provHeaders);
                Assert.Equal(ProvisioningStatus.Ready, ok.Status);

                var validVerifyCs = TlsTestPkiHelper.BuildVerifyFullConnectionString(
                    pgValid.Hostname, pgValid.GetMappedPublicPort(5432), "id_valid", "id_u", "PassValid1!", commonCaPath);
                await using (var conn = new Npgsql.NpgsqlConnection(validVerifyCs))
                {
                    await conn.OpenAsync();
                    await using var cmd = new Npgsql.NpgsqlCommand(
                        "SELECT singleton_id, tenant_id, initial_provisioning_request_id FROM identity.tenant_metadata;",
                        conn);
                    await using var reader = await cmd.ExecuteReaderAsync();
                    Assert.True(await reader.ReadAsync());
                    Assert.Equal(1, reader.GetInt32(0));
                    Assert.Equal(tenantValidId, reader.GetGuid(1));
                    Assert.Equal($"prov-{tenantValidId:N}", reader.GetString(2));
                    Assert.False(await reader.ReadAsync());
                }

                // 2. Esquema/tabla ajena -> FailedPrecondition (IDENTITY_UNKNOWN_DATABASE_SCHEMA)
                var foreignEx = await Assert.ThrowsAsync<RpcException>(() =>
                    provClient.ProvisionInitialClinicAdminAsync(MakeReq(tenantForeignId, "foreign"), provHeaders).ResponseAsync);
                Assert.Equal(StatusCode.FailedPrecondition, foreignEx.StatusCode);
                Assert.Contains("IDENTITY_UNKNOWN_DATABASE_SCHEMA", foreignEx.Status.Detail);

                // 3. Esquema parcial sin tenant_metadata -> FailedPrecondition (IDENTITY_PARTIAL_PREPARATION_STATE)
                var partialEx = await Assert.ThrowsAsync<RpcException>(() =>
                    provClient.ProvisionInitialClinicAdminAsync(MakeReq(tenantPartialId, "partial"), provHeaders).ResponseAsync);
                Assert.Equal(StatusCode.FailedPrecondition, partialEx.StatusCode);
                Assert.Contains("IDENTITY_PARTIAL_PREPARATION_STATE", partialEx.Status.Detail);

                // 4. Apuntar tenantCrossId a la misma BD de tenantValidId -> rechazo en provisioning, login HTTP y IdentityDirectoryService
                var mismatchEx = await Assert.ThrowsAsync<RpcException>(() =>
                    provClient.ProvisionInitialClinicAdminAsync(MakeReq(tenantCrossId, "cross"), provHeaders).ResponseAsync);
                Assert.Equal(StatusCode.FailedPrecondition, mismatchEx.StatusCode);
                Assert.Contains("TENANT_IDENTITY_MISMATCH", mismatchEx.Status.Detail);

                var crossLoginResp = await client.PostAsJsonAsync("/v1/auth/login", new
                {
                    clinicSlug = "clinica-cruzada",
                    email = "admin@valid.vital.demo",
                    password = "AnyPassword1!",
                });
                Assert.Equal(HttpStatusCode.ServiceUnavailable, crossLoginResp.StatusCode);

                var crossDirEx = await Assert.ThrowsAsync<RpcException>(() =>
                    dirClient.GetAccountAuthorizationContextAsync(
                        new GetAccountAuthorizationContextRequest
                        {
                            TenantId = tenantCrossId.ToString("D"),
                            AccountId = ok.InitialAdminAccountId,
                        },
                        dirHeaders).ResponseAsync);
                Assert.Equal(StatusCode.Unavailable, crossDirEx.StatusCode);
                Assert.Contains("IDENTITY_DEPENDENCY_UNAVAILABLE", crossDirEx.Status.Detail);
            }
            finally
            {
                caCert.Dispose();
                caKey.Dispose();
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ProductionMode_SuperAdminBootstrap_AndGlobalDbVerifyFull_WorkIdempotently_AndIgnoreDemoSeed()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-prod-boot-{Guid.NewGuid():N}");
        var trustDir = Path.Combine(tempDir, "trust");
        Directory.CreateDirectory(trustDir);

        try
        {
            var (caCert, caKey) = TlsTestPkiHelper.CreateCertificateAuthority("CN=vital-prod-global-ca");
            try
            {
                var commonCaPath = Path.Combine(trustDir, "ca.crt");
                File.WriteAllText(commonCaPath, caCert.ExportCertificatePem());

                var (pgCertPem, pgKeyPem) = TlsTestPkiHelper.CreateSignedServerCertificate(
                    "localhost",
                    caCert,
                    caKey,
                    ["localhost", "host.docker.internal"],
                    [IPAddress.Loopback]);

                await using var pgGlobal = TlsTestPkiHelper.BuildTlsPostgresContainer(
                    "identity_prod_global",
                    "global_u",
                    "ProdGlobalPass1!",
                    pgCertPem,
                    pgKeyPem);
                await pgGlobal.StartAsync();

                var globalConnFile = Path.Combine(tempDir, "global.connection");
                File.WriteAllText(
                    globalConnFile,
                    TlsTestPkiHelper.BuildRequireConnectionString(
                        pgGlobal.Hostname,
                        pgGlobal.GetMappedPublicPort(5432),
                        "identity_prod_global",
                        "global_u",
                        "ProdGlobalPass1!") + "\n");

                var bootstrapPassFile = Path.Combine(tempDir, "superadmin.pass");
                var smtpPassFile = Path.Combine(tempDir, "smtp.pass");
                const string bootstrapPassword = "ProdRootAdmin!2026";
                File.WriteAllText(bootstrapPassFile, bootstrapPassword + "\n");
                File.WriteAllText(smtpPassFile, "SmtpRelaySecret!2026\n");

                var settings = new Dictionary<string, string?>
                {
                    ["GlobalDatabase:ConnectionStringFilePath"] = globalConnFile,
                    ["GlobalDatabase:RequireVerifyFull"] = "true",
                    ["GlobalDatabase:TrustDirectory"] = trustDir,
                    ["GlobalDatabase:CaFileName"] = "ca.crt",
                    ["TenantDatabases:TrustDirectory"] = trustDir,
                    ["TenantDatabases:CommonCaFileName"] = "ca.crt",
                    ["Jwt:Issuer"] = "saas-identity",
                    ["Jwt:Audience"] = "vital-saas",
                    ["Jwt:PrivateKeyPem"] = MultiPostgresFixture.JwtPrivateKeyPem,
                    ["Jwt:PublicKeyPem"] = MultiPostgresFixture.JwtPublicKeyPem,
                    ["Jwt:RefreshTokenHmacKey"] = MultiPostgresFixture.RefreshTokenHmacKey,
                    ["Email:Mode"] = "Smtp",
                    ["Email:SmtpHost"] = "smtp.vital.internal",
                    ["Email:SmtpPort"] = "587",
                    ["Email:FromAddress"] = "no-reply@vital.demo",
                    ["Email:EnableSsl"] = "true",
                    ["Email:PasswordFilePath"] = smtpPassFile,
                    ["Platform:Mode"] = "Local",
                    ["SeedDemoData"] = "true",
                    ["DemoSeed:Password"] = "DemoPass1!",
                    ["SuperAdminBootstrap:Enabled"] = "true",
                    ["SuperAdminBootstrap:Email"] = "bootstrap@vital.prod",
                    ["SuperAdminBootstrap:FullName"] = "Root Vital Prod",
                    ["SuperAdminBootstrap:PasswordFilePath"] = bootstrapPassFile,
                    ["SuperAdminBootstrap:MustChangePassword"] = "true",
                };

                var cfg = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
                var services = new ServiceCollection();
                services.AddLogging();
                services.AddSingleton<IConfiguration>(cfg);
                services.AddIdentityInfrastructure(cfg, isProduction: true);

                await using var provider = services.BuildServiceProvider();
                using var scope = provider.CreateScope();
                var initializer = scope.ServiceProvider.GetRequiredService<IdentityDbInitializer>();

                // Ejecutar dos veces demuestra idempotencia sin duplicados ni semillas demo en Production.
                await initializer.InitializeGlobalAsync(isProduction: true);
                await initializer.InitializeGlobalAsync(isProduction: true);
                await initializer.InitializeConfiguredDemoTenantsAsync(isProduction: true);

                var dbFactory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<GlobalIdentityDbContext>>();
                await using var db = await dbFactory.CreateDbContextAsync();
                var superAdmins = await db.Accounts
                    .Where(a => a.TenantId == null && a.Role == OrgRole.SUPER_ADMIN)
                    .ToListAsync();
                Assert.Single(superAdmins);
                Assert.Equal("bootstrap@vital.prod", superAdmins[0].Email);
                Assert.True(superAdmins[0].MustChangePassword);
                Assert.Empty(await db.Accounts.Where(a => a.Email == "superadmin@vital.demo").ToListAsync());

                // Production rechaza Email:Mode=LogOnly
                var insecureCfg = new ConfigurationBuilder()
                    .AddInMemoryCollection(new Dictionary<string, string?>(settings) { ["Email:Mode"] = "LogOnly" })
                    .Build();
                var badServices = new ServiceCollection();
                badServices.AddLogging();
                Assert.Throws<InvalidOperationException>(() => badServices.AddIdentityInfrastructure(insecureCfg, isProduction: true));
            }
            finally
            {
                caCert.Dispose();
                caKey.Dispose();
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }
}
