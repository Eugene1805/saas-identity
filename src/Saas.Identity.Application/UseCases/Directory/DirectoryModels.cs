using Saas.Identity.Domain.Common;
using Saas.Identity.Domain.ValueObjects;

namespace Saas.Identity.Application.UseCases.Directory;

public sealed record AccountAuthorizationContextDto(
    Guid AccountId,
    Guid TenantId,
    OrgRole Role,
    bool Active,
    bool MustChangePassword,
    StaffPermissions Permissions,
    IReadOnlyList<Guid> LinkedSpecialistIds,
    ProfessionalAttribution? ProfessionalAttribution);

public sealed record SpecialistDirectoryDto(
    Guid SpecialistId,
    Guid TenantId,
    bool Active,
    string FullName,
    string Specialty,
    bool CanPrescribe,
    ProfessionalAttribution? ProfessionalAttribution);

public static class DirectoryErrors
{
    public static readonly DomainError InvalidArgument = new(
        "IDENTITY_INVALID_ARGUMENT",
        "Los identificadores tenant_id y account_id/specialist_id deben ser UUID válidos no vacíos.",
        400);

    public static readonly DomainError AccountNotFound = new(
        "IDENTITY_ACCOUNT_NOT_FOUND",
        "No se encontró la cuenta solicitada dentro de la clínica.",
        404);

    public static readonly DomainError TenantMismatch = new(
        "IDENTITY_TENANT_MISMATCH",
        "La cuenta consultada no pertenece al tenant solicitado o corresponde a un operador global.",
        403);

    public static readonly DomainError RoleIncompatible = new(
        "IDENTITY_ROLE_INCOMPATIBLE",
        "La cuenta solicitada existe en la clínica pero no tiene el rol ESPECIALISTA.",
        412);

    public static readonly DomainError DependencyUnavailable = new(
        "IDENTITY_DEPENDENCY_UNAVAILABLE",
        "La base de datos de identidad de la clínica no está disponible temporalmente.",
        503);
}
