using Saas.Identity.Application.Ports;
using Saas.Identity.Domain.Common;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.Application.UseCases.Directory;

public sealed class GetSpecialistUseCase(IAccountRepository accountRepository)
{
    public async Task<Result<SpecialistDirectoryDto>> ExecuteAsync(
        Guid tenantId,
        Guid specialistId,
        CancellationToken cancellationToken = default)
    {
        if (tenantId == Guid.Empty || specialistId == Guid.Empty)
        {
            return Result.Failure<SpecialistDirectoryDto>(DirectoryErrors.InvalidArgument);
        }

        try
        {
            var scope = IdentityStoreScope.ForTenant(tenantId);
            var account = await accountRepository.FindByIdAsync(scope, specialistId, cancellationToken);
            if (account is null)
            {
                return Result.Failure<SpecialistDirectoryDto>(DirectoryErrors.AccountNotFound);
            }

            if (account.TenantId != tenantId || account.Role == OrgRole.SUPER_ADMIN)
            {
                return Result.Failure<SpecialistDirectoryDto>(DirectoryErrors.TenantMismatch);
            }

            if (account.Role != OrgRole.ESPECIALISTA)
            {
                return Result.Failure<SpecialistDirectoryDto>(DirectoryErrors.RoleIncompatible);
            }

            return Result.Success(new SpecialistDirectoryDto(
                account.Id,
                tenantId,
                account.Active,
                account.FullName,
                account.Specialty ?? string.Empty,
                account.Permissions.CanPrescribe,
                account.ProfessionalAttribution));
        }
        catch (TenantDatabaseUnavailableException)
        {
            return Result.Failure<SpecialistDirectoryDto>(DirectoryErrors.DependencyUnavailable);
        }
    }
}
