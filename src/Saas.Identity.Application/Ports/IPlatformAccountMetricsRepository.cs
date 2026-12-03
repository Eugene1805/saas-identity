namespace Saas.Identity.Application.Ports;

public sealed record TenantEnabledAccountsCount(Guid TenantId, int EnabledAccounts);

public sealed record PlatformEnabledAccountsSnapshot(
    IReadOnlyList<TenantEnabledAccountsCount> CoveredTenants,
    IReadOnlyList<Guid> UnavailableTenantIds);

public interface IPlatformAccountMetricsRepository
{
    Task<PlatformEnabledAccountsSnapshot> CountEnabledAccountsByTenantAsync(
        CancellationToken cancellationToken = default);
}
