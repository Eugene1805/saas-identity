# IDENTITY-BI-01 — Contrato de Métricas de Cuentas Habilitadas (BI-D01)

## Operación

- **Ruta HTTP:** `GET /v1/metrics/platform/enabled-accounts`
- **Rol permitido:** `SUPER_ADMIN` (exclusivo, sin claim `tenant_id` en el JWT; revalidado activo en Global DB).
- **Contexto de tenant:** Global (`IdentityStoreScope.Global`). Los tokens `SUPER_ADMIN` con `tenant_id` son rechazados con `401`. Roles clínicos (`ADMIN_CLINICA`, `ESPECIALISTA`, `AUXILIAR`) son rechazados con `403 FORBIDDEN_METRICS_ROLE`.
- **Parámetros:** Ninguno.
- **Identificador de KPI (`kpiKey`):** `ENABLED_ACCOUNTS_BY_TENANT`.
- **Unidad de medida:** Conteo entero de cuentas habilitadas (`int`).

## Semántica y Criterio de Cuota

- Reutiliza exactamente el mismo criterio de consumo de cuota de `CreateStaffUseCase`, `UpdateStaffStatusUseCase` y `EfAccountRepository.CountActiveByTenantAsync`:
  `Account.TenantId == tenantId && Account.Active`
- Incluye cuentas activas de `ADMIN_CLINICA`, `ESPECIALISTA` y `AUXILIAR` dentro de cada base de datos de clínica.
- Excluye cuentas globales `SUPER_ADMIN` (almacenadas exclusivamente en Global DB con `tenant_id IS NULL`).
- No excluye cuentas activas por estado operativo de la clínica (una clínica suspendida puede seguir consumiendo capacidad contratada).
- No devuelve cuentas individuales, correos, nombres ni credenciales.

## Cobertura Explícita (`coverage`)

- **Universo descubrible:** `ITenantConnectionResolver.ListConfiguredTenantIds()` (unión de `TenantDatabases:SecretsDirectory` y `TenantDatabases:Connections`).
- **`coverage.source`:** `CONFIGURED_TENANT_DATABASES`.
- **`coverage.isAuthoritativeGlobal`:** `false` (Identity solo conoce sus bases de datos configuradas, no el catálogo maestro de Platform; BI debe contrastar `coverage.coveredTenantIds` contra Platform).
- **`coverage.coveredTenantIds`:** UUIDs de clínicas consultadas satisfactoriamente en orden ascendente (incluye clínicas con conteo `0`).
- **`coverage.unavailableTenantIds`:** UUIDs de clínicas cuya base falló verificación de enlace (`VerifyBoundTenantAsync`, solo lectura sin migraciones) o conectividad.
- Si `configuredTenantCount == 0` o `unavailableTenantIds.Count > 0`, responde `200 OK` con `status = "UNAVAILABLE"` y `data = null` (nunca convierte fallos en `0`).

## Semántica Temporal

- `evaluatedAtGmt6`: instante de evaluación en formato ISO 8601 con offset fijo GMT-6 (`yyyy-MM-ddTHH:mm:ss-06:00`).

## Fallos Esperados

- `401 Unauthorized`: token ausente/inválido, `SUPER_ADMIN` con `tenant_id`, o cuenta inválida.
- `403 Forbidden` (`FORBIDDEN_METRICS_ROLE` / `ACCOUNT_DISABLED`): rol clínico o cuenta `SUPER_ADMIN` inactiva.
- `503 Service Unavailable` (`TENANT_DATABASE_UNAVAILABLE`): indisponibilidad de la base Global al revalidar al actor.

## Ejemplos JSON Sintéticos

### 1. `AVAILABLE` con datos

```json
{
  "kpiKey": "ENABLED_ACCOUNTS_BY_TENANT",
  "status": "AVAILABLE",
  "data": {
    "totalEnabledAccounts": 5,
    "byTenant": [
      {
        "tenantId": "11111111-1111-1111-1111-111111111111",
        "enabledAccounts": 3
      },
      {
        "tenantId": "22222222-2222-2222-2222-222222222222",
        "enabledAccounts": 2
      }
    ]
  },
  "coverage": {
    "source": "CONFIGURED_TENANT_DATABASES",
    "isAuthoritativeGlobal": false,
    "configuredTenantCount": 2,
    "coveredTenantCount": 2,
    "coveredTenantIds": [
      "11111111-1111-1111-1111-111111111111",
      "22222222-2222-2222-2222-222222222222"
    ],
    "unavailableTenantIds": []
  },
  "evaluatedAtGmt6": "2026-12-02T19:50:00-06:00",
  "reason": null
}
```

### 2. `AVAILABLE` con cero real

```json
{
  "kpiKey": "ENABLED_ACCOUNTS_BY_TENANT",
  "status": "AVAILABLE",
  "data": {
    "totalEnabledAccounts": 0,
    "byTenant": [
      {
        "tenantId": "11111111-1111-1111-1111-111111111111",
        "enabledAccounts": 0
      }
    ]
  },
  "coverage": {
    "source": "CONFIGURED_TENANT_DATABASES",
    "isAuthoritativeGlobal": false,
    "configuredTenantCount": 1,
    "coveredTenantCount": 1,
    "coveredTenantIds": [
      "11111111-1111-1111-1111-111111111111"
    ],
    "unavailableTenantIds": []
  },
  "evaluatedAtGmt6": "2026-12-02T19:50:00-06:00",
  "reason": null
}
```

### 3. `UNAVAILABLE` por cobertura incompleta / base indisponible

```json
{
  "kpiKey": "ENABLED_ACCOUNTS_BY_TENANT",
  "status": "UNAVAILABLE",
  "data": null,
  "coverage": {
    "source": "CONFIGURED_TENANT_DATABASES",
    "isAuthoritativeGlobal": false,
    "configuredTenantCount": 2,
    "coveredTenantCount": 1,
    "coveredTenantIds": [
      "11111111-1111-1111-1111-111111111111"
    ],
    "unavailableTenantIds": [
      "33333333-3333-3333-3333-333333333333"
    ]
  },
  "evaluatedAtGmt6": "2026-12-02T19:50:00-06:00",
  "reason": "ONE_OR_MORE_TENANT_DATABASES_UNAVAILABLE"
}
```
