using Saas.Identity.Application.Ports;
using Saas.Identity.Domain.Common;
using Saas.Identity.Domain.Policies;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.Application.UseCases.Metrics;

public sealed class GetPlatformEnabledAccountsMetricUseCase(
    IAccountRepository accountRepository,
    IPlatformAccountMetricsRepository metricsRepository,
    IClockPort clock)
{
    public const string KpiKey = "ENABLED_ACCOUNTS_BY_TENANT";
    public const string CoverageSource = "CONFIGURED_TENANT_DATABASES";

    private static readonly DomainError ForbiddenMetricsRole = new(
        "FORBIDDEN_METRICS_ROLE",
        "Solo SUPER_ADMIN global puede consultar métricas globales de cuentas habilitadas.",
        403);

    public async Task<Result<PlatformEnabledAccountsMetricResponse>> ExecuteAsync(
        Guid actorAccountId,
        IdentityStoreScope actorScope,
        OrgRole actorRole,
        CancellationToken cancellationToken = default)
    {
        if (actorRole != OrgRole.SUPER_ADMIN || !actorScope.IsGlobal)
        {
            return Result.Failure<PlatformEnabledAccountsMetricResponse>(ForbiddenMetricsRole);
        }

        try
        {
            var actorAccount = await accountRepository.FindByIdAsync(
                IdentityStoreScope.Global,
                actorAccountId,
                cancellationToken);

            if (actorAccount is null ||
                actorAccount.TenantId is not null ||
                actorAccount.Role != OrgRole.SUPER_ADMIN)
            {
                return Result.Failure<PlatformEnabledAccountsMetricResponse>(AuthenticationPolicy.InvalidCredentials);
            }

            if (!actorAccount.Active)
            {
                return Result.Failure<PlatformEnabledAccountsMetricResponse>(AuthenticationPolicy.AccountDisabled);
            }

            var snapshot = await metricsRepository.CountEnabledAccountsByTenantAsync(cancellationToken);
            var evaluatedAtGmt6 = Gmt6Clock.FormatIsoGmt6(clock.UtcNow);

            var coveredOrdered = snapshot.CoveredTenants
                .OrderBy(t => t.TenantId)
                .ToList();
            var unavailableIds = snapshot.UnavailableTenantIds
                .Distinct()
                .OrderBy(id => id)
                .ToList();
            var coveredIds = coveredOrdered
                .Select(t => t.TenantId)
                .ToList();

            var configuredCount = coveredIds.Count + unavailableIds.Count;
            var coverage = new TenantCoverageDto(
                CoverageSource,
                IsAuthoritativeGlobal: false,
                ConfiguredTenantCount: configuredCount,
                CoveredTenantCount: coveredIds.Count,
                CoveredTenantIds: coveredIds,
                UnavailableTenantIds: unavailableIds);

            if (configuredCount == 0)
            {
                return Result.Success(new PlatformEnabledAccountsMetricResponse(
                    KpiKey,
                    "UNAVAILABLE",
                    Data: null,
                    coverage,
                    evaluatedAtGmt6,
                    Reason: "NO_CONFIGURED_TENANT_DATABASES"));
            }

            if (unavailableIds.Count > 0)
            {
                return Result.Success(new PlatformEnabledAccountsMetricResponse(
                    KpiKey,
                    "UNAVAILABLE",
                    Data: null,
                    coverage,
                    evaluatedAtGmt6,
                    Reason: "ONE_OR_MORE_TENANT_DATABASES_UNAVAILABLE"));
            }

            var byTenant = coveredOrdered
                .Select(t => new TenantEnabledAccountsDto(t.TenantId, t.EnabledAccounts))
                .ToList();
            var totalEnabledAccounts = checked(byTenant.Sum(t => t.EnabledAccounts));

            return Result.Success(new PlatformEnabledAccountsMetricResponse(
                KpiKey,
                "AVAILABLE",
                new PlatformEnabledAccountsDataDto(totalEnabledAccounts, byTenant),
                coverage,
                evaluatedAtGmt6,
                Reason: null));
        }
        catch (TenantDatabaseUnavailableException)
        {
            return Result.Failure<PlatformEnabledAccountsMetricResponse>(AuthenticationPolicy.TenantDatabaseUnavailable);
        }
    }
}
