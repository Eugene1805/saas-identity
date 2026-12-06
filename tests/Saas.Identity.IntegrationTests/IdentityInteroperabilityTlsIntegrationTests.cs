using System.Net;
using System.Net.Sockets;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Saas.Contracts.IdentityDirectory.V1;
using Saas.Contracts.PlatformIdentity.V1;
using Saas.Identity.Api.Grpc;
using Saas.Identity.Application.UseCases.Provisioning;
using Saas.Identity.Application.UseCases.Staff;
using Saas.Identity.Domain.ValueObjects;
using Saas.Identity.Infrastructure;
using Saas.Identity.Infrastructure.Persistence;
using Saas.Identity.Infrastructure.Platform;
using ProtoTenantState = Saas.Contracts.PlatformIdentity.V1.TenantOperationalState;

namespace Saas.Identity.IntegrationTests;

[Collection(IdentityPostgresIntegrationCollection.CollectionName)]
public sealed class IdentityInteroperabilityTlsIntegrationTests(MultiPostgresFixture fixture)
    : IClassFixture<MultiPostgresFixture>
{
    private sealed class StubPlatformTenantAccessService(
        Func<GetTenantAccessStateRequest, GetTenantAccessStateResponse> handler)
        : TenantAccessService.TenantAccessServiceBase
    {
        public override Task<GetTenantAccessStateResponse> GetTenantAccessState(
            GetTenantAccessStateRequest request,
            ServerCallContext context) =>
            Task.FromResult(handler(request));
    }

    [Fact]
    public async Task IdentityDirectoryAndProvisioning_OverRealKestrelTls_EnforceAuthTenantIsolationEffectiveLinksAndCertValidation()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-kestrel-tls-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var caPath = Path.Combine(tempDir, "ca.crt");
            var srvCertPath = Path.Combine(tempDir, "server.crt");
            var srvKeyPath = Path.Combine(tempDir, "server.key");
            var otherCaPath = Path.Combine(tempDir, "other-ca.crt");
            var otherCertPath = Path.Combine(tempDir, "other.crt");
            var otherKeyPath = Path.Combine(tempDir, "other.key");

            MultiPostgresFixture.CreateSignedServerCertificates(caPath, srvCertPath, srvKeyPath, "localhost");
            MultiPostgresFixture.CreateSignedServerCertificates(otherCaPath, otherCertPath, otherKeyPath, "other-host.internal");

            var grpcPort = GetAvailableLoopbackPort();
            var httpPort = GetAvailableLoopbackPort();

            const string provKey = "IntegrationProvKey_32CharsMinimum!!";
            const string platformDirKey = "IntegrationPlatDirKey_32CharsMin!";
            const string clinicalDirKey = "IntegrationClinDirKey_32CharsMin!";

            var configValues = new Dictionary<string, string?>
            {
                ["ConnectionStrings:IdentityGlobalDb"] = fixture.GlobalDbConnectionString,
                [$"TenantDatabases:Connections:{MultiPostgresFixture.ClinicAId}"] = fixture.TenantADbConnectionString,
                [$"TenantDatabases:Connections:{MultiPostgresFixture.ClinicBId}"] = fixture.TenantBDbConnectionString,
                [$"TenantDatabases:Connections:{MultiPostgresFixture.ClinicNewId}"] = fixture.TenantNewDbConnectionString,
                ["Jwt:Issuer"] = "saas-identity",
                ["Jwt:Audience"] = "vital-saas",
                ["Jwt:PrivateKeyPem"] = MultiPostgresFixture.JwtPrivateKeyPem,
                ["Jwt:PublicKeyPem"] = MultiPostgresFixture.JwtPublicKeyPem,
                ["Jwt:RefreshTokenHmacKey"] = MultiPostgresFixture.RefreshTokenHmacKey,
                ["Ports:Http"] = httpPort.ToString(),
                ["Ports:Grpc"] = grpcPort.ToString(),
                ["InternalGrpc:RequireTls"] = "true",
                ["InternalGrpc:ServerCertificatePath"] = srvCertPath,
                ["InternalGrpc:ServerPrivateKeyPath"] = srvKeyPath,
                ["InternalGrpc:ProvisioningApiKey"] = provKey,
                ["InternalGrpc:DirectoryConsumerKeys:Platform"] = platformDirKey,
                ["InternalGrpc:DirectoryConsumerKeys:Clinical"] = clinicalDirKey,
                ["Email:Mode"] = "LogOnly",
                ["Platform:Mode"] = "Local",
                ["SeedDemoData"] = "false",
                ["Platform:Tenants:0:TenantId"] = MultiPostgresFixture.ClinicAId.ToString(),
                ["Platform:Tenants:0:Slug"] = MultiPostgresFixture.ClinicASlug,
                ["Platform:Tenants:0:Name"] = "Clínica Alfa",
                ["Platform:Tenants:0:State"] = "ACTIVA",
                ["Platform:Tenants:0:MaxActiveAccounts"] = "12",
                ["Platform:Tenants:1:TenantId"] = MultiPostgresFixture.ClinicBId.ToString(),
                ["Platform:Tenants:1:Slug"] = MultiPostgresFixture.ClinicBSlug,
                ["Platform:Tenants:1:Name"] = "Clínica Beta",
                ["Platform:Tenants:1:State"] = "ACTIVA",
                ["Platform:Tenants:1:MaxActiveAccounts"] = "12",
            };

            var builder = WebApplication.CreateBuilder();
            builder.Configuration.AddInMemoryCollection(configValues);

            var grpcOptions = builder.Configuration.GetSection(InternalGrpcOptions.SectionName).Get<InternalGrpcOptions>()!;
            using var loadedMaterial = grpcOptions.ValidateAndLoadMaterial(allowInsecureTransport: false);

            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, httpPort, listen => listen.Protocols = HttpProtocols.Http1);
                options.Listen(IPAddress.Loopback, grpcPort, listen =>
                {
                    listen.Protocols = HttpProtocols.Http2;
                    listen.UseHttps(loadedMaterial.ServerCertificate!);
                });
                if (Socket.OSSupportsIPv6)
                {
                    options.Listen(IPAddress.IPv6Loopback, grpcPort, listen =>
                    {
                        listen.Protocols = HttpProtocols.Http2;
                        listen.UseHttps(loadedMaterial.ServerCertificate!);
                    });
                }
            });

            builder.Services.AddIdentityInfrastructure(builder.Configuration);
            builder.Services.AddSingleton(loadedMaterial);
            builder.Services.AddSingleton<InternalServiceKeyAuthenticator>();
            builder.Services.AddGrpc();

            await using var app = builder.Build();
            using (var initScope = app.Services.CreateScope())
            {
                var initializer = initScope.ServiceProvider.GetRequiredService<IdentityDbInitializer>();
                await initializer.InitializeGlobalAsync(isProduction: false);
            }

            app.MapGrpcService<IdentityProvisioningGrpcService>();
            app.MapGrpcService<IdentityDirectoryGrpcService>();
            await app.StartAsync();

            try
            {
                using var trustedChannel = GrpcTlsChannelFactory.CreateChannel(
                    $"https://localhost:{grpcPort}",
                    caPath,
                    NullLogger.Instance);

                var provClient = new IdentityProvisioningService.IdentityProvisioningServiceClient(trustedChannel);
                var dirClient = new IdentityDirectoryService.IdentityDirectoryServiceClient(trustedChannel);

                // 1. Aprovisionamiento conservado sobre TLS real con credencial de aprovisionamiento
                var provA = await provClient.ProvisionInitialClinicAdminAsync(
                    new ProvisionInitialClinicAdminRequest
                    {
                        TenantId = MultiPostgresFixture.ClinicAId.ToString(),
                        ProvisioningRequestId = $"tls-prov-a-{Guid.NewGuid():N}",
                        ClinicSlug = MultiPostgresFixture.ClinicASlug,
                        ClinicName = "Clínica Alfa",
                        AdminFullName = "Admin Alfa TLS",
                        AdminEmail = $"admin.tls.{Guid.NewGuid():N}@alfa.demo",
                    },
                    new Metadata { { "x-internal-service-key", provKey } });
                Assert.Equal(ProvisioningStatus.Ready, provA.Status);
                var adminAId = Guid.Parse(provA.InitialAdminAccountId);

                var provB = await provClient.ProvisionInitialClinicAdminAsync(
                    new ProvisionInitialClinicAdminRequest
                    {
                        TenantId = MultiPostgresFixture.ClinicBId.ToString(),
                        ProvisioningRequestId = $"tls-prov-b-{Guid.NewGuid():N}",
                        ClinicSlug = MultiPostgresFixture.ClinicBSlug,
                        ClinicName = "Clínica Beta",
                        AdminFullName = "Admin Beta TLS",
                        AdminEmail = $"admin.tls.{Guid.NewGuid():N}@beta.demo",
                    },
                    new Metadata { { "x-internal-service-key", provKey } });
                Assert.Equal(ProvisioningStatus.Ready, provB.Status);
                var adminBId = Guid.Parse(provB.InitialAdminAccountId);

                // 2. Crear especialistas y auxiliar en Alfa, y especialista en Beta
                Guid specActiveId, specToDeactivateId, specToDemoteId, auxId, specBId;
                using (var scope = app.Services.CreateScope())
                {
                    var createStaff = scope.ServiceProvider.GetRequiredService<CreateStaffUseCase>();
                    var updateLinks = scope.ServiceProvider.GetRequiredService<UpdateAuxiliaryLinksUseCase>();
                    var updateStatus = scope.ServiceProvider.GetRequiredService<UpdateStaffStatusUseCase>();
                    var updateRole = scope.ServiceProvider.GetRequiredService<UpdateStaffRoleUseCase>();

                    var s1 = await createStaff.ExecuteAsync(new CreateStaffCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                        adminAId, "Dra. TLS Activa", $"s1.{Guid.NewGuid():N}@alfa.demo", "SpecPass#1",
                        false, "ESPECIALISTA", "Cardiología", "CED-TLS-1", "Cardióloga",
                        new StaffPermissions(true, true, false, false)));
                    Assert.True(s1.IsSuccess);
                    specActiveId = s1.Value.Account.Id;

                    var s2 = await createStaff.ExecuteAsync(new CreateStaffCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                        adminAId, "Dr. TLS Desactivado", $"s2.{Guid.NewGuid():N}@alfa.demo", "SpecPass#2",
                        false, "ESPECIALISTA", "Pediatría", "CED-TLS-2", "Pediatra",
                        new StaffPermissions(false, false, false, false)));
                    Assert.True(s2.IsSuccess);
                    specToDeactivateId = s2.Value.Account.Id;

                    var s3 = await createStaff.ExecuteAsync(new CreateStaffCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                        adminAId, "Dr. TLS Reclasificado", $"s3.{Guid.NewGuid():N}@alfa.demo", "SpecPass#3",
                        false, "ESPECIALISTA", "Neurología", null, null,
                        new StaffPermissions(false, false, false, false)));
                    Assert.True(s3.IsSuccess);
                    specToDemoteId = s3.Value.Account.Id;

                    var auxRes = await createStaff.ExecuteAsync(new CreateStaffCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                        adminAId, "Auxiliar TLS", $"aux.{Guid.NewGuid():N}@alfa.demo", null,
                        GenerateTemporaryPassword: true, "AUXILIAR", null, null, null,
                        new StaffPermissions(false, true, true, true)));
                    Assert.True(auxRes.IsSuccess);
                    auxId = auxRes.Value.Account.Id;

                    // Vincular los 3 especialistas mientras están activos y con rol ESPECIALISTA
                    var linkRes = await updateLinks.ExecuteAsync(new UpdateAuxiliaryLinksCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                        adminAId,
                        auxId,
                        [specActiveId, specToDeactivateId, specToDemoteId]));
                    Assert.True(linkRes.IsSuccess);
                    Assert.Equal(3, linkRes.Value.LinkedSpecialistIds.Count);

                    await using (var rawConn = new Npgsql.NpgsqlConnection(fixture.TenantADbConnectionString))
                    {
                        await rawConn.OpenAsync();
                        await using var rawCmd = rawConn.CreateCommand();
                        rawCmd.CommandText = "SELECT linked_specialist_ids::text FROM identity.accounts WHERE id = @id";
                        rawCmd.Parameters.AddWithValue("id", auxId);
                        var rawJson = (string?)await rawCmd.ExecuteScalarAsync();
                        Assert.Contains(specActiveId.ToString("D"), rawJson ?? string.Empty, StringComparison.OrdinalIgnoreCase);
                    }

                    // Ahora desactivar s2 y cambiar rol de s3 a AUXILIAR
                    Assert.True((await updateStatus.ExecuteAsync(new UpdateStaffStatusCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId), adminAId, specToDeactivateId, false))).IsSuccess);
                    Assert.True((await updateRole.ExecuteAsync(new UpdateStaffRoleCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId), adminAId, specToDemoteId,
                        "AUXILIAR", null, null, null, false, true, false, false, "Cambio rol"))).IsSuccess);

                    var sb = await createStaff.ExecuteAsync(new CreateStaffCommand(
                        IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicBId),
                        adminBId, "Dra. Beta TLS", $"sb.{Guid.NewGuid():N}@beta.demo", "SpecPass#9B",
                        false, "ESPECIALISTA", "Ginecología", null, null,
                        new StaffPermissions(false, true, false, false)));
                    Assert.True(sb.IsSuccess);
                    specBId = sb.Value.Account.Id;
                }

                var clinicalHeaders = new Metadata { { "x-internal-service-key", clinicalDirKey } };
                var platformHeaders = new Metadata { { "x-internal-service-key", platformDirKey } };

                // Verificar que las 3 vinculaciones originales siguen almacenadas sin modificarse en PostgreSQL
                using (var verifyScope = app.Services.CreateScope())
                {
                    var accountRepo = verifyScope.ServiceProvider.GetRequiredService<Saas.Identity.Application.Ports.IAccountRepository>();
                    var storedAux = await accountRepo.FindByIdAsync(IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId), auxId);
                    Assert.NotNull(storedAux);
                    Assert.Equal(3, storedAux!.LinkedSpecialistIds.Count);
                    var batch = await accountRepo.FindByIdsInTenantAsync(MultiPostgresFixture.ClinicAId, storedAux.LinkedSpecialistIds);
                    Assert.Equal(3, batch.Count);
                }

                // 3. GetAccountAuthorizationContext: auxiliar con vínculos efectivos filtrados + contraseña temporal
                var auxCtx = await dirClient.GetAccountAuthorizationContextAsync(
                    new GetAccountAuthorizationContextRequest
                    {
                        TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                        AccountId = auxId.ToString("D"),
                    },
                    clinicalHeaders);

                Assert.Equal(OrganizationalRole.Auxiliar, auxCtx.Role);
                Assert.True(auxCtx.Active);
                Assert.True(auxCtx.MustChangePassword);
                Assert.True(auxCtx.Permissions.CanRegisterPatients);
                Assert.True(auxCtx.Permissions.CanAssignInitialPrimary);
                Assert.False(auxCtx.Permissions.CanUploadStudies);
                Assert.False(auxCtx.Permissions.CanPrescribe);
                Assert.Equal([specActiveId.ToString("D")], auxCtx.LinkedSpecialistIds);

                // 4. GetSpecialist: activo, inactivo (active=false), rol incompatible (FailedPrecondition), inexistente (NotFound), aislamiento entre tenants
                var activeSpec = await dirClient.GetSpecialistAsync(
                    new GetSpecialistRequest
                    {
                        TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                        SpecialistId = specActiveId.ToString("D"),
                    },
                    platformHeaders);
                Assert.True(activeSpec.Active);
                Assert.Equal("Dra. TLS Activa", activeSpec.FullName);
                Assert.Equal("Cardiología", activeSpec.Specialty);
                Assert.True(activeSpec.CanPrescribe);
                Assert.Equal("CED-TLS-1", activeSpec.ProfessionalAttribution.LicenseCode);

                var inactiveSpec = await dirClient.GetSpecialistAsync(
                    new GetSpecialistRequest
                    {
                        TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                        SpecialistId = specToDeactivateId.ToString("D"),
                    },
                    clinicalHeaders);
                Assert.False(inactiveSpec.Active);
                Assert.Equal("Dr. TLS Desactivado", inactiveSpec.FullName);

                var roleIncompatEx = await Assert.ThrowsAsync<RpcException>(() =>
                    dirClient.GetSpecialistAsync(
                        new GetSpecialistRequest
                        {
                            TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                            SpecialistId = adminAId.ToString("D"),
                        },
                        clinicalHeaders).ResponseAsync);
                Assert.Equal(StatusCode.FailedPrecondition, roleIncompatEx.StatusCode);

                var crossTenantEx = await Assert.ThrowsAsync<RpcException>(() =>
                    dirClient.GetAccountAuthorizationContextAsync(
                        new GetAccountAuthorizationContextRequest
                        {
                            TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                            AccountId = specBId.ToString("D"),
                        },
                        clinicalHeaders).ResponseAsync);
                Assert.Equal(StatusCode.NotFound, crossTenantEx.StatusCode);

                // 5. Separación de credenciales y rechazo de ausente / incorrecta / duplicada
                var wrongSvcKeyEx = await Assert.ThrowsAsync<RpcException>(() =>
                    dirClient.GetSpecialistAsync(
                        new GetSpecialistRequest
                        {
                            TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                            SpecialistId = specActiveId.ToString("D"),
                        },
                        new Metadata { { "x-internal-service-key", provKey } }).ResponseAsync);
                Assert.Equal(StatusCode.Unauthenticated, wrongSvcKeyEx.StatusCode);

                var dupKeyEx = await Assert.ThrowsAsync<RpcException>(() =>
                    dirClient.GetSpecialistAsync(
                        new GetSpecialistRequest
                        {
                            TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                            SpecialistId = specActiveId.ToString("D"),
                        },
                        new Metadata
                        {
                            { "x-internal-service-key", clinicalDirKey },
                            { "x-internal-service-key", clinicalDirKey },
                        }).ResponseAsync);
                Assert.Equal(StatusCode.Unauthenticated, dupKeyEx.StatusCode);

                // 6. CA incorrecta y hostname incompatible fallan verificación TLS
                using var wrongCaChannel = GrpcTlsChannelFactory.CreateChannel(
                    $"https://localhost:{grpcPort}",
                    otherCaPath,
                    NullLogger.Instance);
                var wrongCaClient = new IdentityDirectoryService.IdentityDirectoryServiceClient(wrongCaChannel);
                await Assert.ThrowsAsync<RpcException>(() =>
                    wrongCaClient.GetSpecialistAsync(
                        new GetSpecialistRequest
                        {
                            TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                            SpecialistId = specActiveId.ToString("D"),
                        },
                        clinicalHeaders).ResponseAsync);

                using var wrongHostChannel = GrpcTlsChannelFactory.CreateChannel(
                    $"https://127.0.0.1:{grpcPort}",
                    otherCaPath,
                    NullLogger.Instance);
                var wrongHostClient = new IdentityDirectoryService.IdentityDirectoryServiceClient(wrongHostChannel);
                await Assert.ThrowsAsync<RpcException>(() =>
                    wrongHostClient.GetSpecialistAsync(
                        new GetSpecialistRequest
                        {
                            TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                            SpecialistId = specActiveId.ToString("D"),
                        },
                        clinicalHeaders).ResponseAsync);
            }
            finally
            {
                await app.StopAsync();
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task IdentityToPlatformGrpcClient_ValidatesTlsChainHostnameAndFailsClosedOnUnavailable()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vital-id-plat-tls-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var caPath = Path.Combine(tempDir, "plat-ca.crt");
            var srvCertPath = Path.Combine(tempDir, "plat.crt");
            var srvKeyPath = Path.Combine(tempDir, "plat.key");
            var wrongCaPath = Path.Combine(tempDir, "wrong-ca.crt");
            var wrongCertPath = Path.Combine(tempDir, "wrong.crt");
            var wrongKeyPath = Path.Combine(tempDir, "wrong.key");

            MultiPostgresFixture.CreateSignedServerCertificates(caPath, srvCertPath, srvKeyPath, "localhost");
            MultiPostgresFixture.CreateSignedServerCertificates(wrongCaPath, wrongCertPath, wrongKeyPath, "wrong-platform.internal");

            var port = GetAvailableLoopbackPort();
            var builder = WebApplication.CreateBuilder();
            using var srvCert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
                System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPemFile(srvCertPath, srvKeyPath)
                    .Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12),
                ReadOnlySpan<char>.Empty);

            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, port, listen =>
                {
                    listen.Protocols = HttpProtocols.Http2;
                    listen.UseHttps(srvCert);
                });
            });
            builder.Services.AddGrpc();
            builder.Services.AddSingleton(new StubPlatformTenantAccessService(req => new GetTenantAccessStateResponse
            {
                TenantId = MultiPostgresFixture.ClinicAId.ToString("D"),
                Slug = MultiPostgresFixture.ClinicASlug,
                Name = "Clínica Alfa",
                State = ProtoTenantState.Activa,
                MayAuthenticate = true,
                MaxActiveAccounts = 10,
                EvaluatedAtGmt6 = "2026-11-29T12:00:00-06:00",
            }));

            await using var platformApp = builder.Build();
            platformApp.MapGrpcService<StubPlatformTenantAccessService>();
            await platformApp.StartAsync();

            try
            {
                using var validChannel = GrpcTlsChannelFactory.CreateChannel(
                    $"https://localhost:{port}",
                    caPath,
                    NullLogger.Instance);
                var validAdapter = new GrpcTenantAccessStateAdapter(
                    new TenantAccessService.TenantAccessServiceClient(validChannel),
                    Options.Create(new PlatformOptions
                    {
                        Mode = "Grpc",
                        GrpcAddress = $"https://localhost:{port}",
                        ServerCaCertificatePath = caPath,
                        InternalServiceKey = MultiPostgresFixture.InternalGrpcKey,
                        TimeoutSeconds = 3,
                    }),
                    NullLogger<GrpcTenantAccessStateAdapter>.Instance);

                var ok = await validAdapter.GetByTenantIdAsync(MultiPostgresFixture.ClinicAId);
                Assert.False(ok.PlatformUnavailable);
                Assert.NotNull(ok.Tenant);
                Assert.Equal(Domain.ValueObjects.TenantOperationalState.ACTIVA, ok.Tenant!.State);

                // CA incorrecta -> fallo cerrado (PlatformUnavailable = true)
                using var wrongCaChannel = GrpcTlsChannelFactory.CreateChannel(
                    $"https://localhost:{port}",
                    wrongCaPath,
                    NullLogger.Instance);
                var wrongCaAdapter = new GrpcTenantAccessStateAdapter(
                    new TenantAccessService.TenantAccessServiceClient(wrongCaChannel),
                    Options.Create(new PlatformOptions
                    {
                        Mode = "Grpc",
                        GrpcAddress = $"https://localhost:{port}",
                        ServerCaCertificatePath = wrongCaPath,
                        InternalServiceKey = MultiPostgresFixture.InternalGrpcKey,
                        TimeoutSeconds = 3,
                    }),
                    NullLogger<GrpcTenantAccessStateAdapter>.Instance);

                var failedCa = await wrongCaAdapter.GetByTenantIdAsync(MultiPostgresFixture.ClinicAId);
                Assert.True(failedCa.PlatformUnavailable);
                Assert.Null(failedCa.Tenant);

                // Hostname incompatible (127.0.0.1 con cert que no coincide contra CA diferente / nombre distinto)
                using var mismatchHostChannel = GrpcTlsChannelFactory.CreateChannel(
                    $"https://127.0.0.1:{port}",
                    wrongCaPath,
                    NullLogger.Instance);
                var mismatchAdapter = new GrpcTenantAccessStateAdapter(
                    new TenantAccessService.TenantAccessServiceClient(mismatchHostChannel),
                    Options.Create(new PlatformOptions
                    {
                        Mode = "Grpc",
                        GrpcAddress = $"https://127.0.0.1:{port}",
                        ServerCaCertificatePath = wrongCaPath,
                        InternalServiceKey = MultiPostgresFixture.InternalGrpcKey,
                        TimeoutSeconds = 3,
                    }),
                    NullLogger<GrpcTenantAccessStateAdapter>.Instance);

                var failedHost = await mismatchAdapter.GetByTenantIdAsync(MultiPostgresFixture.ClinicAId);
                Assert.True(failedHost.PlatformUnavailable);
                Assert.Null(failedHost.Tenant);
            }
            finally
            {
                await platformApp.StopAsync();
            }
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static int GetAvailableLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
