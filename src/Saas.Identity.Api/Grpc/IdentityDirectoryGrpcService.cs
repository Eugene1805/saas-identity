using Grpc.Core;
using Saas.Contracts.IdentityDirectory.V1;
using Saas.Identity.Application.UseCases.Directory;
using Saas.Identity.Domain.Common;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.Api.Grpc;

internal sealed class IdentityDirectoryGrpcService(
    GetAccountAuthorizationContextUseCase getAccountContextUseCase,
    GetSpecialistUseCase getSpecialistUseCase,
    InternalServiceKeyAuthenticator authenticator,
    ILogger<IdentityDirectoryGrpcService> logger)
    : IdentityDirectoryService.IdentityDirectoryServiceBase
{
    public override async Task<GetAccountAuthorizationContextResponse> GetAccountAuthorizationContext(
        GetAccountAuthorizationContextRequest request,
        ServerCallContext context)
    {
        var consumer = authenticator.EnsureDirectoryAuthenticated(
            context.RequestHeaders,
            logger,
            nameof(GetAccountAuthorizationContext));

        if (!Guid.TryParse(request.TenantId, out var tenantId) ||
            !Guid.TryParse(request.AccountId, out var accountId) ||
            tenantId == Guid.Empty ||
            accountId == Guid.Empty)
        {
            throw ToRpcException(DirectoryErrors.InvalidArgument);
        }

        var result = await getAccountContextUseCase.ExecuteAsync(tenantId, accountId, context.CancellationToken);
        if (result.IsFailure)
        {
            LogDirectoryFailure(nameof(GetAccountAuthorizationContext), consumer, tenantId, result.Error);
            throw ToRpcException(result.Error);
        }

        var dto = result.Value;
        var response = new GetAccountAuthorizationContextResponse
        {
            AccountId = dto.AccountId.ToString("D"),
            TenantId = dto.TenantId.ToString("D"),
            Role = MapRole(dto.Role),
            Active = dto.Active,
            MustChangePassword = dto.MustChangePassword,
            Permissions = new StaffPermissionsSnapshot
            {
                CanPrescribe = dto.Permissions.CanPrescribe,
                CanRegisterPatients = dto.Permissions.CanRegisterPatients,
                CanAssignInitialPrimary = dto.Permissions.CanAssignInitialPrimary,
                CanUploadStudies = dto.Permissions.CanUploadStudies,
            },
        };

        foreach (var specialistId in dto.LinkedSpecialistIds)
        {
            response.LinkedSpecialistIds.Add(specialistId.ToString("D"));
        }

        if (dto.ProfessionalAttribution is not null)
        {
            response.ProfessionalAttribution = new ProfessionalAttributionSummary
            {
                LicenseCode = dto.ProfessionalAttribution.LicenseCode,
                Title = dto.ProfessionalAttribution.Title,
            };
        }

        return response;
    }

    public override async Task<GetSpecialistResponse> GetSpecialist(
        GetSpecialistRequest request,
        ServerCallContext context)
    {
        var consumer = authenticator.EnsureDirectoryAuthenticated(
            context.RequestHeaders,
            logger,
            nameof(GetSpecialist));

        if (!Guid.TryParse(request.TenantId, out var tenantId) ||
            !Guid.TryParse(request.SpecialistId, out var specialistId) ||
            tenantId == Guid.Empty ||
            specialistId == Guid.Empty)
        {
            throw ToRpcException(DirectoryErrors.InvalidArgument);
        }

        var result = await getSpecialistUseCase.ExecuteAsync(tenantId, specialistId, context.CancellationToken);
        if (result.IsFailure)
        {
            LogDirectoryFailure(nameof(GetSpecialist), consumer, tenantId, result.Error);
            throw ToRpcException(result.Error);
        }

        var dto = result.Value;
        var response = new GetSpecialistResponse
        {
            SpecialistId = dto.SpecialistId.ToString("D"),
            TenantId = dto.TenantId.ToString("D"),
            Active = dto.Active,
            FullName = dto.FullName,
            Specialty = dto.Specialty,
            CanPrescribe = dto.CanPrescribe,
        };

        if (dto.ProfessionalAttribution is not null)
        {
            response.ProfessionalAttribution = new ProfessionalAttributionSummary
            {
                LicenseCode = dto.ProfessionalAttribution.LicenseCode,
                Title = dto.ProfessionalAttribution.Title,
            };
        }

        return response;
    }

    private void LogDirectoryFailure(string operation, string consumer, Guid tenantId, DomainError error)
    {
        if (error.Code == DirectoryErrors.TenantMismatch.Code)
        {
            logger.LogError(
                "Inconsistencia de tenant detectada en {Operation} para consumidor={Consumer}, TenantId={TenantId}, ErrorCode={ErrorCode}.",
                operation,
                consumer,
                tenantId,
                error.Code);
            return;
        }

        if (error.Code == DirectoryErrors.DependencyUnavailable.Code)
        {
            logger.LogError(
                "Dependencia de persistencia no disponible en {Operation} para consumidor={Consumer}, TenantId={TenantId}, ErrorCode={ErrorCode}.",
                operation,
                consumer,
                tenantId,
                error.Code);
        }
    }

    private static OrganizationalRole MapRole(OrgRole role) =>
        role switch
        {
            OrgRole.ADMIN_CLINICA => OrganizationalRole.AdminClinica,
            OrgRole.ESPECIALISTA => OrganizationalRole.Especialista,
            OrgRole.AUXILIAR => OrganizationalRole.Auxiliar,
            _ => OrganizationalRole.Unspecified,
        };

    private static RpcException ToRpcException(DomainError error)
    {
        var statusCode = error.Code switch
        {
            "IDENTITY_INVALID_ARGUMENT" => StatusCode.InvalidArgument,
            "IDENTITY_ACCOUNT_NOT_FOUND" => StatusCode.NotFound,
            "IDENTITY_TENANT_MISMATCH" => StatusCode.PermissionDenied,
            "IDENTITY_ROLE_INCOMPATIBLE" => StatusCode.FailedPrecondition,
            "IDENTITY_DEPENDENCY_UNAVAILABLE" => StatusCode.Unavailable,
            _ => StatusCode.Internal,
        };

        return new RpcException(new Status(statusCode, $"[{error.Code}] {error.Message}"));
    }
}
