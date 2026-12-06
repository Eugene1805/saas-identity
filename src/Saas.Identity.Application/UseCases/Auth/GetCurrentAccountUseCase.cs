using Saas.Identity.Application.Ports;
using Saas.Identity.Domain.Common;
using Saas.Identity.Domain.Policies;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.Application.UseCases.Auth;

public sealed class GetCurrentAccountUseCase(
    IAccountRepository accountRepository,
    ITenantAccessStatePort tenantAccessStatePort)
{
    public async Task<Result<AccountProfileDto>> ExecuteAsync(
        IdentityStoreScope storeScope,
        Guid accountId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var account = await accountRepository.FindByIdAsync(storeScope, accountId, cancellationToken);
            if (account is null || account.TenantId != storeScope.TenantId)
            {
                return Result.Failure<AccountProfileDto>(AuthenticationPolicy.InvalidCredentials);
            }

            if (!account.Active)
            {
                return Result.Failure<AccountProfileDto>(AuthenticationPolicy.AccountDisabled);
            }

            if (storeScope.TenantId is Guid tenantId)
            {
                var lookup = await tenantAccessStatePort.GetByTenantIdAsync(tenantId, cancellationToken);
                var tenantCheck = AuthenticationPolicy.ValidateTenantAccess(
                    lookup.Tenant,
                    lookup.PlatformUnavailable);
                if (tenantCheck.IsFailure)
                {
                    return Result.Failure<AccountProfileDto>(tenantCheck.Error);
                }
            }

            var profile = SessionAssembler.ToAccountProfileDto(account);
            if (account.Role != OrgRole.AUXILIAR || storeScope.TenantId is not Guid clinicId)
            {
                return Result.Success(profile);
            }

            var linkedIds = account.LinkedSpecialistIds.ToHashSet();
            if (linkedIds.Count == 0 || account.MustChangePassword)
            {
                return Result.Success(profile with { LinkedSpecialists = [] });
            }

            var specialists = await accountRepository.FindByIdsInTenantAsync(clinicId, linkedIds, cancellationToken);
            var effectiveLinks = specialists
                .Where(candidate => candidate.TenantId == clinicId && linkedIds.Contains(candidate.Id) &&
                    candidate.Active && candidate.Role == OrgRole.ESPECIALISTA)
                .OrderBy(candidate => candidate.FullName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(candidate => candidate.Id)
                .Select(candidate => new LinkedSpecialistSummaryDto(candidate.Id, candidate.FullName))
                .ToArray();
            return Result.Success(profile with { LinkedSpecialists = effectiveLinks });
        }
        catch (TenantDatabaseUnavailableException)
        {
            return Result.Failure<AccountProfileDto>(AuthenticationPolicy.TenantDatabaseUnavailable);
        }
    }
}
