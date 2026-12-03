using Microsoft.AspNetCore.Mvc;
using Saas.Identity.Application.UseCases.Metrics;

namespace Saas.Identity.Api.Endpoints;

internal static class MetricsEndpoints
{
    public static void MapMetricsEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/v1/metrics")
            .WithTags("Metrics")
            .RequireAuthorization();

        group.MapGet("/platform/enabled-accounts", async (
                HttpContext httpContext,
                GetPlatformEnabledAccountsMetricUseCase useCase,
                CancellationToken cancellationToken) =>
            {
                if (!httpContext.User.TryGetActorIdentity(out var actor))
                {
                    return Results.Unauthorized();
                }

                var result = await useCase.ExecuteAsync(
                    actor.AccountId,
                    actor.StoreScope,
                    actor.Role,
                    cancellationToken);

                return result.IsSuccess
                    ? Results.Ok(result.Value)
                    : ProblemDetailsMapper.ToProblem(result.Error, httpContext);
            })
            .WithName("GetPlatformEnabledAccountsMetric")
            .WithSummary("Obtiene el conteo global y por clínica de cuentas habilitadas (BI-D01).")
            .WithDescription(
                "Exclusivo de SUPER_ADMIN global sin tenant_id. Cuenta cuentas activas por clínica usando exactamente el criterio de cuota " +
                "(Account.TenantId == tenantId && Account.Active), excluyendo cuentas globales SUPER_ADMIN y reportando cobertura explícita de bases configuradas.")
            .Produces<PlatformEnabledAccountsMetricResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ProblemDetails>(StatusCodes.Status403Forbidden)
            .Produces<ProblemDetails>(StatusCodes.Status503ServiceUnavailable);
    }
}
