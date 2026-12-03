namespace Saas.Identity.Application.UseCases.Metrics;

public sealed record TenantEnabledAccountsDto(
    Guid TenantId,
    int EnabledAccounts);

public sealed record PlatformEnabledAccountsDataDto(
    int TotalEnabledAccounts,
    IReadOnlyList<TenantEnabledAccountsDto> ByTenant);

public sealed record TenantCoverageDto(
    string Source,
    bool IsAuthoritativeGlobal,
    int ConfiguredTenantCount,
    int CoveredTenantCount,
    IReadOnlyList<Guid> CoveredTenantIds,
    IReadOnlyList<Guid> UnavailableTenantIds);

public sealed record PlatformEnabledAccountsMetricResponse(
    string KpiKey,
    string Status,
    PlatformEnabledAccountsDataDto? Data,
    TenantCoverageDto Coverage,
    string EvaluatedAtGmt6,
    string? Reason);
