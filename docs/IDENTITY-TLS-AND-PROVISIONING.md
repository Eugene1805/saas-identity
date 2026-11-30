# Seguridad TLS, PostgreSQL VerifyFull y Vinculacion Multitenant en saas-identity

Este documento describe la configuracion operativa de transporte gRPC TLS, validacion de confianza PostgreSQL (`SslMode=VerifyFull`), primera vinculacion atomica multitenant y bootstrap seguro de `SUPER_ADMIN` en `saas-identity` (sobre `IDENTITY-INT-01` + PR #4).

## 1. Servidor gRPC interno (puerto 8082)

- `InternalGrpc:RequireTls` (por defecto `true`): exige certificado TLS externo en Kestrel (`HttpProtocols.Http2` + `UseHttps`). Fuera de `Development`, deshabilitar TLS falla cerrado al arrancar.
- `InternalGrpc:ServerCertificatePath` / `InternalGrpc:ServerPrivateKeyPath`: rutas PEM montadas externamente.
- `InternalGrpc:ProvisioningApiKey` o `ProvisioningApiKeyFilePath` (>= 32 bytes UTF-8; `ApiKey` heredada >= 16 bytes): credencial exclusiva de `IdentityProvisioningService` (`x-internal-service-key`).
- `InternalGrpc:DirectoryConsumerKeys` / `DirectoryConsumerKeyFilePaths`: credenciales independientes por consumidor (`Platform`, `Clinical`, etc.) para `IdentityDirectoryService` (`GetAccountAuthorizationContext`, `GetSpecialist`). Se rechazan claves duplicadas o iguales a provisioning.
- Contratos Protobuf:
  - `protos/platform_identity/v1/platform_identity.proto` (sin cambios).
  - `protos/identity_directory/v1/identity_directory.proto` (`IdentityDirectoryService`).

## 2. Cliente gRPC hacia Platform

- `Platform:Mode=Grpc`
- `Platform:GrpcAddress`: default `https://platform-api:8092` (`https://` obligatorio, sin fallback a `h2c`).
- `Platform:ServerCaCertificatePath`: ruta PEM de la CA para validar cadena, SAN hostname y EKU `ServerAuthentication` (`1.3.6.1.5.5.7.3.1`).
- `Platform:InternalServiceKeyFilePath` (o `Platform:InternalServiceKey`, >= 16 bytes UTF-8).

## 3. PostgreSQL VerifyFull y destino multitenant

- Bases privadas de tenant (`TenantDatabases`):
  - `SecretsDirectory` (`{tenantId:D}.connection` o archivos CNPG) y `Connections`.
  - `TenantDatabases:RequireVerifyFull`: fuerza `SslMode=VerifyFull` con CA confiable desde `TrustDirectory` (`/etc/saas/pki/postgresql`) + `CommonCaFileName` (`ca.crt`), con soporte controlado de `LegacyLabException`. Rechaza `Disable`, `TrustServerCertificate=true` y `RootCertificate` arbitrario en el DSN.
  - `TenantDatabases:EnforceDestinationPolicy`: valida host `pg-{tenantId:N}-rw.{ExpectedNamespace}.{ServiceDnsSuffix}`, puerto `5432`, base `identity` y usuario `identity_owner`.
- Base global privada (`GlobalDatabase`):
  - Soporta `GlobalDatabase:ConnectionStringFilePath` o `ConnectionStrings:IdentityGlobalDb`.
  - Cuando `GlobalDatabase:RequireVerifyFull=true` o `ASPNETCORE_ENVIRONMENT=Production`, exige `SslMode=VerifyFull` contra `GlobalDatabase:TrustDirectory`/`CaFileName` (con rechazo fail-closed de degradacion TLS, `TrustServerCertificate=true` o `RootCertificate` en el DSN).

## 4. Primera vinculacion atomica (`identity.tenant_metadata`)

- La migracion `20261130021316_AddTenantMetadataBinding` crea la tabla singleton `identity.tenant_metadata` (`singleton_id = 1`, `tenant_id`, `initialized_at_utc`, `initial_provisioning_request_id`).
- `EfTenantDatabaseMigrator` usa `pg_try_advisory_lock` acotado (`PreparationLockTimeoutSeconds`, default `10s`):
  - BD vacia: ejecuta el script completo de migraciones + `INSERT INTO identity.tenant_metadata` dentro de una sola transaccion ACID.
  - BD con tablas/esquemas ajenos: falla cerrado con `IDENTITY_UNKNOWN_DATABASE_SCHEMA` (`FailedPrecondition`).
  - BD con tablas parciales sin `identity.tenant_metadata`: falla cerrado con `IDENTITY_PARTIAL_PREPARATION_STATE` (`FailedPrecondition`).
  - BD ya vinculada a otro `tenant_id`: falla cerrado con `TENANT_IDENTITY_MISMATCH` (`FailedPrecondition` en provisioning; `Unavailable` HTTP `503` / gRPC en lecturas y escrituras).
- En runtime, todos los repositorios de tenant verifican `VerifyBoundTenantAsync` (con cache por `(tenantId, connectionString)`).

## 5. Bootstrap seguro de SUPER_ADMIN y SMTP en Production

- `SuperAdminBootstrap:Enabled=true` crea idempotente la cuenta global inicial `SUPER_ADMIN` leyendo la clave desde `SuperAdminBootstrap:PasswordFilePath` y validandola contra `PasswordPolicy`.
- `SeedDemoData` se ignora siempre cuando `ASPNETCORE_ENVIRONMENT=Production`.
- En `Production`, `Email:Mode` debe ser `Smtp` con `EnableSsl=true`, `SmtpHost`, `FromAddress` y `SmtpPort` validos (`Email:PasswordFilePath` recomendado).
