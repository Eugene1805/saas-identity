using Saas.Identity.Application.Ports;
using Saas.Identity.Domain.Common;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.Application.UseCases.Directory;

public sealed class GetAccountAuthorizationContextUseCase(IAccountRepository accountRepository)
{
    public async Task<Result<AccountAuthorizationContextDto>> ExecuteAsync(
        Guid tenantId,
        Guid accountId,
        CancellationToken cancellationToken = default)
    {
        if (tenantId == Guid.Empty || accountId == Guid.Empty)
        {
            return Result.Failure<AccountAuthorizationContextDto>(DirectoryErrors.InvalidArgument);
        }

        try
        {
            var scope = IdentityStoreScope.ForTenant(tenantId);
            var account = await accountRepository.FindByIdAsync(scope, accountId, cancellationToken);
            if (account is null)
            {
                return Result.Failure<AccountAuthorizationContextDto>(DirectoryErrors.AccountNotFound);
            }

            if (account.TenantId != tenantId || account.Role == OrgRole.SUPER_ADMIN)
            {
                return Result.Failure<AccountAuthorizationContextDto>(DirectoryErrors.TenantMismatch);
            }

            var effectiveLinkedSpecialists = await ResolveEffectiveLinkedSpecialistsAsync(
                tenantId,
                account.Role,
                account.LinkedSpecialistIds,
                cancellationToken);

            var attribution = account.Role == OrgRole.ESPECIALISTA
                ? account.ProfessionalAttribution
                : null;

            return Result.Success(new AccountAuthorizationContextDto(
                account.Id,
                tenantId,
                account.Role,
                account.Active,
                account.MustChangePassword,
                account.Permissions,
                effectiveLinkedSpecialists,
                attribution));
        }
        catch (TenantDatabaseUnavailableException)
        {
            return Result.Failure<AccountAuthorizationContextDto>(DirectoryErrors.DependencyUnavailable);
        }
    }

    private async Task<IReadOnlyList<Guid>> ResolveEffectiveLinkedSpecialistsAsync(
        Guid tenantId,
        OrgRole role,
        IReadOnlyList<Guid> storedLinkedIds,
        CancellationToken cancellationToken)
    {
        if (role != OrgRole.AUXILIAR || storedLinkedIds.Count == 0)
        {
            return [];
        }

        var linkedAccounts = await accountRepository.FindByIdsInTenantAsync(
            tenantId,
            storedLinkedIds,
            cancellationToken);

        var activeSpecialistIds = linkedAccounts
            .Where(a => a.TenantId == tenantId && a.Role == OrgRole.ESPECIALISTA && a.Active)
            .Select(a => a.Id)
            .ToHashSet();

        return storedLinkedIds
            .Where(activeSpecialistIds.Contains)
            .Distinct()
            .ToArray();
    }
}
