using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using Saas.Contracts.PlatformIdentity.V1;
using Saas.Identity.Application.Ports;
using Saas.Identity.Application.UseCases.Auth;
using Saas.Identity.Application.UseCases.Metrics;
using Saas.Identity.Application.UseCases.Staff;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.IntegrationTests;

[Collection(IdentityPostgresIntegrationCollection.CollectionName)]
public sealed class PlatformEnabledAccountsMetricsIntegrationTests(MultiPostgresFixture fixture)
    : IClassFixture<MultiPostgresFixture>
{
    private static string MintJwt(
        Guid subjectId,
        string role,
        Guid? tenantId = null)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(MultiPostgresFixture.JwtPrivateKeyPem);
        var credentials = new SigningCredentials(
            new RsaSecurityKey(rsa.ExportParameters(true)),
            SecurityAlgorithms.RsaSha256);

        var now = DateTime.UtcNow;
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, subjectId.ToString()),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
            new("role", role),
        };
        if (tenantId is Guid tid)
        {
            claims.Add(new Claim("tenant_id", tid.ToString()));
        }

        var token = new JwtSecurityToken(
            issuer: "saas-identity",
            audience: "vital-saas",
            claims: claims,
            notBefore: now.AddMinutes(-1),
            expires: now.AddMinutes(10),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static async Task ProvisionClinicAsync(
        HttpClient client,
        Guid tenantId,
        string slug,
        string name,
        string email)
    {
        using var channel = GrpcChannel.ForAddress(
            client.BaseAddress!,
            new GrpcChannelOptions { HttpClient = client });
        var grpcClient = new IdentityProvisioningService.IdentityProvisioningServiceClient(channel);
        var headers = new Metadata
        {
            { "x-internal-service-key", MultiPostgresFixture.InternalGrpcKey },
        };

        try
        {
            var resp = await grpcClient.ProvisionInitialClinicAdminAsync(
                new ProvisionInitialClinicAdminRequest
                {
                    TenantId = tenantId.ToString(),
                    ProvisioningRequestId = $"prov-{slug}-{Guid.NewGuid():N}",
                    ClinicSlug = slug,
                    ClinicName = name,
                    AdminFullName = $"Admin {name}",
                    AdminEmail = email,
                },
                headers);
            Assert.Equal(ProvisioningStatus.Ready, resp.Status);
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.AlreadyExists)
        {
            // Ya aprovisionada en el contenedor compartido de la clase de pruebas.
        }
    }

    [Fact]
    public async Task EnabledAccountsMetric_MatchesQuotaCounts_IncludesZeroAndSuspendedClinics_AndEnforcesAuth()
    {
        // Only ClinicA and ClinicB configured (exclude unprovisioned ClinicNew/ClinicRace for AVAILABLE test)
        var overrides = new Dictionary<string, string?>
        {
            [$"TenantDatabases:Connections:{MultiPostgresFixture.ClinicNewId}"] = "",
            [$"TenantDatabases:Connections:{MultiPostgresFixture.ClinicRaceId}"] = "",
            ["OpenApi:Enabled"] = "true",
        };

        await using var factory = fixture.CreateFactory(configOverrides: overrides);
        var client = factory.CreateDefaultClient();

        await ProvisionClinicAsync(client, MultiPostgresFixture.ClinicAId, MultiPostgresFixture.ClinicASlug, "Clínica Alfa", $"admin.alfa.{Guid.NewGuid():N}@vital.demo");
        await ProvisionClinicAsync(client, MultiPostgresFixture.ClinicBId, MultiPostgresFixture.ClinicBSlug, "Clínica Beta", $"admin.beta.{Guid.NewGuid():N}@vital.demo");

        // 1. Login as seeded SuperAdmin in Global DB
        var loginResp = await client.PostAsJsonAsync(
            "/v1/auth/platform/login",
            new { email = "superadmin@vital.demo", password = MultiPostgresFixture.SuperAdminPassword });
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        var loginJson = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        var superAdminJwt = loginJson.GetProperty("accessToken").GetString()!;

        // 2. Unauthenticated -> 401
        var unauthResp = await client.GetAsync("/v1/metrics/platform/enabled-accounts");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

        // 3. SUPER_ADMIN token WITH tenant_id -> 401
        var badSuperJwt = MintJwt(Guid.NewGuid(), "SUPER_ADMIN", MultiPostgresFixture.ClinicAId);
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/v1/metrics/platform/enabled-accounts"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", badSuperJwt);
            var badResp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, badResp.StatusCode);
        }

        // 4. Clinical role -> 403 FORBIDDEN_METRICS_ROLE
        var clinicJwt = MintJwt(Guid.NewGuid(), "ADMIN_CLINICA", MultiPostgresFixture.ClinicAId);
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/v1/metrics/platform/enabled-accounts"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", clinicJwt);
            var forbiddenResp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, forbiddenResp.StatusCode);
        }

        // 5. Inspect current seeded counts & modify ClinicA (deactivate one user) and ClinicB (deactivate all -> 0 real)
        int expectedA;
        int expectedB;
        using (var scope = factory.Services.CreateScope())
        {
            var repo = scope.ServiceProvider.GetRequiredService<IAccountRepository>();
            var createStaff = scope.ServiceProvider.GetRequiredService<CreateStaffUseCase>();
            var updateStatus = scope.ServiceProvider.GetRequiredService<UpdateStaffStatusUseCase>();

            var staffA = await repo.ListByTenantAsync(MultiPostgresFixture.ClinicAId);
            var activeAdminA = staffA.First(a => a.Role == OrgRole.ADMIN_CLINICA && a.Active);

            var spec1 = await createStaff.ExecuteAsync(new CreateStaffCommand(
                IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                activeAdminA.Id,
                "Dr. Activo",
                $"activo.{Guid.NewGuid():N}@vital.demo",
                "ClinicaAlfa#2026",
                GenerateTemporaryPassword: false,
                "ESPECIALISTA",
                "Medicina General",
                "CED-100",
                "Médico General",
                new StaffPermissions(true, true, false, false)));
            Assert.True(spec1.IsSuccess);

            var spec2 = await createStaff.ExecuteAsync(new CreateStaffCommand(
                IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                activeAdminA.Id,
                "Dr. Inactivo",
                $"inactivo.{Guid.NewGuid():N}@vital.demo",
                "ClinicaAlfa#2026",
                GenerateTemporaryPassword: false,
                "ESPECIALISTA",
                "Medicina General",
                "CED-101",
                "Médico General",
                new StaffPermissions(true, true, false, false)));
            Assert.True(spec2.IsSuccess);

            var deactA = await updateStatus.ExecuteAsync(new UpdateStaffStatusCommand(
                IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicAId),
                activeAdminA.Id,
                spec2.Value.Account.Id,
                Active: false));
            Assert.True(deactA.IsSuccess);

            // Deactivate every active account in ClinicB directly via repository to verify real 0 count
            var staffB = await repo.ListByTenantAsync(MultiPostgresFixture.ClinicBId);
            foreach (var acc in staffB.Where(a => a.Active))
            {
                acc.SetActive(false);
                await repo.UpdateAsync(IdentityStoreScope.ForTenant(MultiPostgresFixture.ClinicBId), acc);
            }

            expectedA = await repo.CountActiveByTenantAsync(MultiPostgresFixture.ClinicAId);
            expectedB = await repo.CountActiveByTenantAsync(MultiPostgresFixture.ClinicBId);
            Assert.True(expectedA > 0);
            Assert.Equal(0, expectedB);
        }

        // 6. Query metric as valid SUPER_ADMIN
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/v1/metrics/platform/enabled-accounts"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", superAdminJwt);
            var okResp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);

            var body = await okResp.Content.ReadFromJsonAsync<PlatformEnabledAccountsMetricResponse>();
            Assert.NotNull(body);
            Assert.Equal("ENABLED_ACCOUNTS_BY_TENANT", body.KpiKey);
            Assert.Equal("AVAILABLE", body.Status);
            Assert.Null(body.Reason);
            Assert.EndsWith("-06:00", body.EvaluatedAtGmt6, StringComparison.Ordinal);

            Assert.NotNull(body.Data);
            Assert.Equal(expectedA + expectedB, body.Data.TotalEnabledAccounts);
            Assert.Equal(2, body.Data.ByTenant.Count);

            var entryA = body.Data.ByTenant.Single(t => t.TenantId == MultiPostgresFixture.ClinicAId);
            var entryB = body.Data.ByTenant.Single(t => t.TenantId == MultiPostgresFixture.ClinicBId);
            Assert.Equal(expectedA, entryA.EnabledAccounts);
            Assert.Equal(expectedB, entryB.EnabledAccounts);

            Assert.Equal("CONFIGURED_TENANT_DATABASES", body.Coverage.Source);
            Assert.False(body.Coverage.IsAuthoritativeGlobal);
            Assert.Equal(2, body.Coverage.ConfiguredTenantCount);
            Assert.Equal(2, body.Coverage.CoveredTenantCount);
            Assert.Contains(MultiPostgresFixture.ClinicAId, body.Coverage.CoveredTenantIds);
            Assert.Contains(MultiPostgresFixture.ClinicBId, body.Coverage.CoveredTenantIds);
            Assert.Empty(body.Coverage.UnavailableTenantIds);
        }

        // 7. Verify OpenAPI contains the new endpoint with Bearer security
        var openApiJson = await client.GetStringAsync("/openapi/v1.json");
        Assert.Contains("/v1/metrics/platform/enabled-accounts", openApiJson, StringComparison.Ordinal);
        using var openApiDoc = JsonDocument.Parse(openApiJson);
        var pathObj = openApiDoc.RootElement
            .GetProperty("paths")
            .GetProperty("/v1/metrics/platform/enabled-accounts")
            .GetProperty("get");
        Assert.True(pathObj.TryGetProperty("security", out var sec) && sec.GetArrayLength() > 0);
    }

    [Fact]
    public async Task EnabledAccountsMetric_UnprovisionedConfiguredTenant_ReturnsUnavailableWithoutMutatingDatabase()
    {
        // ClinicNewId is configured in MultiPostgresFixture but unprovisioned (empty DB); exclude ClinicRaceId
        var overrides = new Dictionary<string, string?>
        {
            [$"TenantDatabases:Connections:{MultiPostgresFixture.ClinicRaceId}"] = "",
        };

        await using var factory = fixture.CreateFactory(configOverrides: overrides);
        var client = factory.CreateDefaultClient();

        await ProvisionClinicAsync(client, MultiPostgresFixture.ClinicAId, MultiPostgresFixture.ClinicASlug, "Clínica Alfa", $"admin.alfa.{Guid.NewGuid():N}@vital.demo");
        await ProvisionClinicAsync(client, MultiPostgresFixture.ClinicBId, MultiPostgresFixture.ClinicBSlug, "Clínica Beta", $"admin.beta.{Guid.NewGuid():N}@vital.demo");

        var loginResp = await client.PostAsJsonAsync(
            "/v1/auth/platform/login",
            new { email = "superadmin@vital.demo", password = MultiPostgresFixture.SuperAdminPassword });
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        var loginJson = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        var superAdminJwt = loginJson.GetProperty("accessToken").GetString()!;

        using var req = new HttpRequestMessage(HttpMethod.Get, "/v1/metrics/platform/enabled-accounts");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", superAdminJwt);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var body = await resp.Content.ReadFromJsonAsync<PlatformEnabledAccountsMetricResponse>();
        Assert.NotNull(body);
        Assert.Equal("UNAVAILABLE", body.Status);
        Assert.Null(body.Data);
        Assert.Equal("ONE_OR_MORE_TENANT_DATABASES_UNAVAILABLE", body.Reason);
        Assert.Equal(3, body.Coverage.ConfiguredTenantCount);
        Assert.Equal(2, body.Coverage.CoveredTenantCount);
        Assert.Contains(MultiPostgresFixture.ClinicNewId, body.Coverage.UnavailableTenantIds);

        // Verify ClinicNew DB was NOT mutated (no identity schema tables created)
        await using var conn = new NpgsqlConnection(fixture.TenantNewDbConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'identity';";
        var tableCount = Convert.ToInt32(await cmd.ExecuteScalarAsync());
        Assert.Equal(0, tableCount);
    }
}
