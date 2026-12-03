using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Saas.Identity.Application.Ports;
using Saas.Identity.Infrastructure.Persistence.Tenancy;

namespace Saas.Identity.Infrastructure.Persistence.Repositories;

internal sealed class EfPlatformAccountMetricsRepository(
    ITenantConnectionResolver connectionResolver,
    ITenantDbContextFactory dbContextFactory,
    ITenantDatabaseMigratorPort databaseMigrator,
    ILogger<EfPlatformAccountMetricsRepository> logger) : IPlatformAccountMetricsRepository
{
    public async Task<PlatformEnabledAccountsSnapshot> CountEnabledAccountsByTenantAsync(
        CancellationToken cancellationToken = default)
    {
        var configuredTenantIds = connectionResolver
            .ListConfiguredTenantIds()
            .OrderBy(id => id)
            .ToList();

        if (configuredTenantIds.Count == 0)
        {
            return new PlatformEnabledAccountsSnapshot([], []);
        }

        var covered = new List<TenantEnabledAccountsCount>(configuredTenantIds.Count);
        var unavailable = new List<Guid>();

        foreach (var tenantId in configuredTenantIds)
        {
            try
            {
                var count = await TenantPersistenceHelper.ExecuteAsync(
                    dbContextFactory,
                    databaseMigrator,
                    tenantId,
                    db => db.Accounts
                        .AsNoTracking()
                        .CountAsync(a => a.TenantId == tenantId && a.Active, cancellationToken),
                    cancellationToken);

                covered.Add(new TenantEnabledAccountsCount(tenantId, count));
            }
            catch (TenantDatabaseUnavailableException ex)
            {
                logger.LogWarning(
                    "Tenant database unavailable during platform enabled-accounts metric aggregation. TenantId={TenantId}, ErrorCode={ErrorCode}",
                    tenantId,
                    ex.ErrorCode);
                unavailable.Add(tenantId);
            }
        }

        return new PlatformEnabledAccountsSnapshot(covered, unavailable);
    }
}
