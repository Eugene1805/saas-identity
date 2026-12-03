using Saas.Identity.Application.Ports;
using Saas.Identity.Application.UseCases.Metrics;
using Saas.Identity.Domain.Entities;
using Saas.Identity.Domain.ValueObjects;
using Saas.Identity.Infrastructure.Security;

namespace Saas.Identity.UnitTests;

public sealed class MetricsUseCasesTests
{
    private static readonly Guid SuperAdminId = Guid.Parse("90000000-0000-0000-0000-000000000001");
    private static readonly Guid TenantAId = Guid.Parse("10000000-0000-0000-0000-000000000001");
    private static readonly Guid TenantBId = Guid.Parse("10000000-0000-0000-0000-000000000002");
    private static readonly Guid TenantZeroId = Guid.Parse("10000000-0000-0000-0000-000000000003");

    private sealed class FakePlatformAccountMetricsRepository : IPlatformAccountMetricsRepository
    {
        public List<TenantEnabledAccountsCount> CoveredTenants { get; } = [];
        public List<Guid> UnavailableTenantIds { get; } = [];

        public Task<PlatformEnabledAccountsSnapshot> CountEnabledAccountsByTenantAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new PlatformEnabledAccountsSnapshot(CoveredTenants, UnavailableTenantIds));
    }

    private static (InMemoryAccountRepo Accounts, FakePlatformAccountMetricsRepository MetricsRepo, FakeClock Clock)
        CreateFixture(bool superAdminActive = true)
    {
        var clock = new FakeClock(DateTimeOffset.Parse("2026-12-02T19:50:00-06:00"));
        var hasher = new Pbkdf2PasswordHasherAdapter();
        var accounts = new InMemoryAccountRepo();

        var superAdmin = IdentityAccount.Create(
            SuperAdminId,
            tenantId: null,
            "Super Admin",
            "superadmin@vital.demo",
            hasher.Hash("SuperAdminPass#2026"),
            OrgRole.SUPER_ADMIN,
            active: superAdminActive,
            specialty: null,
            professionalAttribution: null,
            StaffPermissions.None,
            linkedSpecialistIds: null,
            createdAtUtc: clock.UtcNow,
            mustChangePassword: false);
        accounts.Seed(superAdmin);

        return (accounts, new FakePlatformAccountMetricsRepository(), clock);
    }

    [Fact]
    public async Task ExecuteAsync_AuthorizedSuperAdmin_ReturnsOrderedBreakdownAndCoverage()
    {
        var (accounts, metricsRepo, clock) = CreateFixture();
        metricsRepo.CoveredTenants.AddRange([
            new TenantEnabledAccountsCount(TenantBId, 2),
            new TenantEnabledAccountsCount(TenantZeroId, 0),
            new TenantEnabledAccountsCount(TenantAId, 4),
        ]);

        var sut = new GetPlatformEnabledAccountsMetricUseCase(accounts, metricsRepo, clock);
        var result = await sut.ExecuteAsync(SuperAdminId, IdentityStoreScope.Global, OrgRole.SUPER_ADMIN);

        Assert.True(result.IsSuccess);
        Assert.Equal("ENABLED_ACCOUNTS_BY_TENANT", result.Value.KpiKey);
        Assert.Equal("AVAILABLE", result.Value.Status);
        Assert.Equal("2026-12-02T19:50:00-06:00", result.Value.EvaluatedAtGmt6);
        Assert.Null(result.Value.Reason);

        Assert.NotNull(result.Value.Data);
        Assert.Equal(6, result.Value.Data.TotalEnabledAccounts);
        Assert.Collection(
            result.Value.Data.ByTenant,
            t => { Assert.Equal(TenantAId, t.TenantId); Assert.Equal(4, t.EnabledAccounts); },
            t => { Assert.Equal(TenantBId, t.TenantId); Assert.Equal(2, t.EnabledAccounts); },
            t => { Assert.Equal(TenantZeroId, t.TenantId); Assert.Equal(0, t.EnabledAccounts); });

        Assert.Equal("CONFIGURED_TENANT_DATABASES", result.Value.Coverage.Source);
        Assert.False(result.Value.Coverage.IsAuthoritativeGlobal);
        Assert.Equal(3, result.Value.Coverage.ConfiguredTenantCount);
        Assert.Equal(3, result.Value.Coverage.CoveredTenantCount);
        Assert.Equal([TenantAId, TenantBId, TenantZeroId], result.Value.Coverage.CoveredTenantIds);
        Assert.Empty(result.Value.Coverage.UnavailableTenantIds);
    }

    [Theory]
    [InlineData(OrgRole.ADMIN_CLINICA)]
    [InlineData(OrgRole.ESPECIALISTA)]
    [InlineData(OrgRole.AUXILIAR)]
    public async Task ExecuteAsync_ClinicalRoles_AreRejectedWith403(OrgRole role)
    {
        var (accounts, metricsRepo, clock) = CreateFixture();
        var sut = new GetPlatformEnabledAccountsMetricUseCase(accounts, metricsRepo, clock);

        var result = await sut.ExecuteAsync(Guid.NewGuid(), IdentityStoreScope.ForTenant(TenantAId), role);

        Assert.True(result.IsFailure);
        Assert.Equal(403, result.Error.HttpStatus);
        Assert.Equal("FORBIDDEN_METRICS_ROLE", result.Error.Code);
    }

    [Fact]
    public async Task ExecuteAsync_SuperAdminWithTenantScope_IsRejectedWith403()
    {
        var (accounts, metricsRepo, clock) = CreateFixture();
        var sut = new GetPlatformEnabledAccountsMetricUseCase(accounts, metricsRepo, clock);

        var result = await sut.ExecuteAsync(SuperAdminId, IdentityStoreScope.ForTenant(TenantAId), OrgRole.SUPER_ADMIN);

        Assert.True(result.IsFailure);
        Assert.Equal(403, result.Error.HttpStatus);
        Assert.Equal("FORBIDDEN_METRICS_ROLE", result.Error.Code);
    }

    [Fact]
    public async Task ExecuteAsync_InactiveSuperAdmin_IsRejected()
    {
        var (accounts, metricsRepo, clock) = CreateFixture(superAdminActive: false);
        var sut = new GetPlatformEnabledAccountsMetricUseCase(accounts, metricsRepo, clock);

        var result = await sut.ExecuteAsync(SuperAdminId, IdentityStoreScope.Global, OrgRole.SUPER_ADMIN);

        Assert.True(result.IsFailure);
        Assert.Equal(403, result.Error.HttpStatus);
        Assert.Equal("ACCOUNT_DISABLED", result.Error.Code);
    }

    [Fact]
    public async Task ExecuteAsync_UnavailableTenantDatabase_ReturnsUnavailableWithNullDataAndExplicitCoverage()
    {
        var (accounts, metricsRepo, clock) = CreateFixture();
        metricsRepo.CoveredTenants.Add(new TenantEnabledAccountsCount(TenantAId, 3));
        metricsRepo.UnavailableTenantIds.Add(TenantBId);

        var sut = new GetPlatformEnabledAccountsMetricUseCase(accounts, metricsRepo, clock);
        var result = await sut.ExecuteAsync(SuperAdminId, IdentityStoreScope.Global, OrgRole.SUPER_ADMIN);

        Assert.True(result.IsSuccess);
        Assert.Equal("UNAVAILABLE", result.Value.Status);
        Assert.Null(result.Value.Data);
        Assert.Equal("ONE_OR_MORE_TENANT_DATABASES_UNAVAILABLE", result.Value.Reason);
        Assert.Equal(2, result.Value.Coverage.ConfiguredTenantCount);
        Assert.Equal(1, result.Value.Coverage.CoveredTenantCount);
        Assert.Equal([TenantAId], result.Value.Coverage.CoveredTenantIds);
        Assert.Equal([TenantBId], result.Value.Coverage.UnavailableTenantIds);
    }

    [Fact]
    public async Task ExecuteAsync_NoConfiguredTenants_ReturnsUnavailable()
    {
        var (accounts, metricsRepo, clock) = CreateFixture();
        var sut = new GetPlatformEnabledAccountsMetricUseCase(accounts, metricsRepo, clock);

        var result = await sut.ExecuteAsync(SuperAdminId, IdentityStoreScope.Global, OrgRole.SUPER_ADMIN);

        Assert.True(result.IsSuccess);
        Assert.Equal("UNAVAILABLE", result.Value.Status);
        Assert.Null(result.Value.Data);
        Assert.Equal("NO_CONFIGURED_TENANT_DATABASES", result.Value.Reason);
        Assert.Equal(0, result.Value.Coverage.ConfiguredTenantCount);
        Assert.Empty(result.Value.Coverage.CoveredTenantIds);
    }
}
