using Grpc.Core;
using Saas.Contracts.PlatformIdentity.V1;
using Saas.Identity.Application.Ports;
using Saas.Identity.Application.UseCases.Provisioning;
using DomainStatus = Saas.Identity.Domain.ValueObjects.ProvisioningRecordStatus;
using ProtoStatus = Saas.Contracts.PlatformIdentity.V1.ProvisioningStatus;

namespace Saas.Identity.Api.Grpc;

internal sealed class IdentityProvisioningGrpcService(
    ProvisionInitialClinicAdminUseCase useCase,
    InternalServiceKeyAuthenticator authenticator,
    ILogger<IdentityProvisioningGrpcService> logger)
    : IdentityProvisioningService.IdentityProvisioningServiceBase
{
    public override async Task<ProvisionInitialClinicAdminResponse> ProvisionInitialClinicAdmin(
        ProvisionInitialClinicAdminRequest request,
        ServerCallContext context)
    {
        authenticator.EnsureProvisioningAuthenticated(
            context.RequestHeaders,
            logger,
            nameof(ProvisionInitialClinicAdmin));

        if (!Guid.TryParse(request.TenantId, out var tenantId))
        {
            throw new RpcException(new Status(
                StatusCode.InvalidArgument,
                "El campo tenant_id debe tener formato UUID válido."));
        }

        try
        {
            var result = await useCase.ExecuteAsync(
                new ProvisionInitialClinicAdminCommand(
                    tenantId,
                    request.ProvisioningRequestId,
                    request.ClinicSlug,
                    request.ClinicName,
                    request.AdminFullName,
                    request.AdminEmail),
                context.CancellationToken);

            if (result.IsFailure)
            {
                var grpcCode = result.Error.Code switch
                {
                    "VALIDATION_ERROR" => StatusCode.InvalidArgument,
                    "PROVISIONING_CONFLICT" => StatusCode.FailedPrecondition,
                    "INITIAL_ADMIN_ALREADY_EXISTS" or "DUPLICATE_STAFF_EMAIL" => StatusCode.AlreadyExists,
                    "EMAIL_DELIVERY_FAILED" or "TENANT_DATABASE_UNAVAILABLE" => StatusCode.Unavailable,
                    _ => result.Error.HttpStatus == 503 ? StatusCode.Unavailable : StatusCode.Internal,
                };

                throw new RpcException(new Status(grpcCode, $"{result.Error.Code}: {result.Error.Message}"));
            }

            var value = result.Value;
            return new ProvisionInitialClinicAdminResponse
            {
                TenantId = value.TenantId.ToString(),
                ProvisioningRequestId = value.ProvisioningRequestId,
                InitialAdminAccountId = value.InitialAdminAccountId.ToString(),
                Status = MapStatus(value.Status),
                EvaluatedAtGmt6 = value.EvaluatedAtGmt6,
                TemporaryPasswordEmailSent = value.TemporaryPasswordEmailSent,
            };
        }
        catch (TenantDatabaseUnavailableException ex)
        {
            throw MapTenantDatabaseExceptionToRpc(ex, logger);
        }
    }

    internal static RpcException MapTenantDatabaseExceptionToRpc(
        TenantDatabaseUnavailableException ex,
        ILogger logger)
    {
        var (statusCode, safeDetail) = ex.ErrorCode switch
        {
            "TENANT_IDENTITY_MISMATCH"
                or "IDENTITY_UNKNOWN_DATABASE_SCHEMA"
                or "IDENTITY_PARTIAL_PREPARATION_STATE"
                or "IDENTITY_INCOMPATIBLE_MIGRATION_HISTORY"
                or "IDENTITY_PG_TLS_DOWNGRADE_REJECTED"
                or "IDENTITY_PG_UNTRUSTED_DSN_CA_PATH"
                or "IDENTITY_PG_CA_INVALID"
                or "IDENTITY_CONNECTION_INVALID"
                => (StatusCode.FailedPrecondition, $"[{ex.ErrorCode}] {ex.Message}"),
            "IDENTITY_PREPARATION_BUSY"
                => (StatusCode.Aborted, $"[{ex.ErrorCode}] {ex.Message}"),
            _ => (StatusCode.Unavailable, $"[{ex.ErrorCode}] Dependencia PostgreSQL del tenant no disponible."),
        };

        logger.LogWarning(
            "Preparacion gRPC fail-closed para TenantId={TenantId} (ErrorCode={ErrorCode}, StatusCode={StatusCode}).",
            ex.TenantId,
            ex.ErrorCode,
            statusCode);

        return new RpcException(new Status(statusCode, safeDetail));
    }

    private static ProtoStatus MapStatus(DomainStatus status) =>
        status switch
        {
            DomainStatus.PENDING_ACTIVATION => ProtoStatus.PendingActivation,
            DomainStatus.READY => ProtoStatus.Ready,
            DomainStatus.FAILED => ProtoStatus.Failed,
            _ => ProtoStatus.Unspecified,
        };
}
