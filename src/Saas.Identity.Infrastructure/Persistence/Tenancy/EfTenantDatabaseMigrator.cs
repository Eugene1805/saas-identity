using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Options;
using Npgsql;
using Saas.Identity.Application.Ports;
using Saas.Identity.Infrastructure.Persistence.Repositories;

namespace Saas.Identity.Infrastructure.Persistence.Tenancy;

internal sealed class EfTenantDatabaseMigrator(
    TenantDataSourcePool dataSourcePool,
    ITenantDbContextFactory tenantDbContextFactory,
    IOptions<TenantDatabasesOptions> databaseOptions,
    IClockPort clock)
    : ITenantDatabaseMigratorPort
{
    private const long MigrationAdvisoryLockSalt = 0x4D494752_54454E41; // MIGRTENA

    private static readonly HashSet<string> ExpectedIdentityTables = new(StringComparer.Ordinal)
    {
        "__EFMigrationsHistory",
        "tenant_metadata",
        "accounts",
        "refresh_tokens",
        "role_audit_entries",
        "provisioning_records",
    };

    private readonly ConcurrentDictionary<Guid, string> _migratedConnections = new();
    private readonly ConcurrentDictionary<Guid, string> _verifiedBindings = new();
    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _tenantLocks = new();

    public async Task EnsureMigratedAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var (connectionString, dataSource) = dataSourcePool.GetConnection(tenantId);
        if (_migratedConnections.TryGetValue(tenantId, out var migratedCs) &&
            string.Equals(migratedCs, connectionString, StringComparison.Ordinal))
        {
            return;
        }

        var semaphore = _tenantLocks.GetOrAdd(tenantId, static _ => new SemaphoreSlim(1, 1));
        await semaphore.WaitAsync(cancellationToken);
        try
        {
            if (_migratedConnections.TryGetValue(tenantId, out migratedCs) &&
                string.Equals(migratedCs, connectionString, StringComparison.Ordinal))
            {
                return;
            }

            var lockKey = ComputeAdvisoryLockKey(tenantId, MigrationAdvisoryLockSalt);
            await using var lockConn = await dataSource.OpenConnectionAsync(cancellationToken);
            var lockTimeout = TimeSpan.FromSeconds(
                Math.Clamp(databaseOptions.Value.PreparationLockTimeoutSeconds, 1, 30));

            await AcquireAdvisoryLockBoundedAsync(lockConn, lockKey, tenantId, lockTimeout, cancellationToken);

            try
            {
                var existingTables = await ListUserTablesAsync(lockConn, cancellationToken);
                ValidateNoForeignSchemasOrTables(existingTables, tenantId);

                await using var dbContext = tenantDbContextFactory.CreateDbContext(tenantId);
                if (existingTables.Count == 0)
                {
                    await InitializeEmptyDatabaseTransactionallyAsync(
                        lockConn,
                        dbContext,
                        tenantId,
                        clock.UtcNow,
                        cancellationToken);
                }
                else
                {
                    await VerifyAndAdvanceBoundDatabaseAsync(
                        lockConn,
                        dbContext,
                        existingTables,
                        tenantId,
                        cancellationToken);
                }

                await VerifyPostMigrationStateAsync(lockConn, dbContext, tenantId, cancellationToken);
                _migratedConnections[tenantId] = connectionString;
                _verifiedBindings[tenantId] = connectionString;
            }
            finally
            {
                await ReleaseAdvisoryLockBestEffortAsync(lockConn, lockKey);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException &&
                                   ex is not TenantDatabaseUnavailableException &&
                                   TenantPersistenceHelper.IsConnectivityFailure(ex))
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "TENANT_DATABASE_UNAVAILABLE",
                $"Error de conectividad al migrar la base de datos del tenant {tenantId}.",
                ex);
        }
        finally
        {
            semaphore.Release();
        }
    }

    public async Task VerifyBoundTenantAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var (connectionString, dataSource) = dataSourcePool.GetConnection(tenantId);
        if (_verifiedBindings.TryGetValue(tenantId, out var verifiedCs) &&
            string.Equals(verifiedCs, connectionString, StringComparison.Ordinal))
        {
            return;
        }

        var semaphore = _tenantLocks.GetOrAdd(tenantId, static _ => new SemaphoreSlim(1, 1));
        await semaphore.WaitAsync(cancellationToken);
        try
        {
            if (_verifiedBindings.TryGetValue(tenantId, out verifiedCs) &&
                string.Equals(verifiedCs, connectionString, StringComparison.Ordinal))
            {
                return;
            }

            await using var conn = await dataSource.OpenConnectionAsync(cancellationToken);
            var tables = await ListUserTablesAsync(conn, cancellationToken);
            ValidateNoForeignSchemasOrTables(tables, tenantId);

            if (tables.Count == 0 || !HasTenantMetadataTable(tables))
            {
                throw new TenantDatabaseUnavailableException(
                    tenantId,
                    "IDENTITY_PARTIAL_PREPARATION_STATE",
                    "La base de datos del tenant no ha sido inicializada con metadata de vinculacion.");
            }

            var boundTenantId = await ReadBoundTenantIdAsync(conn, cancellationToken);
            if (boundTenantId is null)
            {
                throw new TenantDatabaseUnavailableException(
                    tenantId,
                    "IDENTITY_PARTIAL_PREPARATION_STATE",
                    "La tabla identity.tenant_metadata carece de registro de vinculacion.");
            }

            if (boundTenantId.Value != tenantId)
            {
                throw new TenantDatabaseUnavailableException(
                    tenantId,
                    "TENANT_IDENTITY_MISMATCH",
                    "La base de datos esta vinculada a otro identificador de clinica.");
            }

            _verifiedBindings[tenantId] = connectionString;
        }
        catch (Exception ex) when (ex is not OperationCanceledException &&
                                   ex is not TenantDatabaseUnavailableException &&
                                   TenantPersistenceHelper.IsConnectivityFailure(ex))
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "TENANT_DATABASE_UNAVAILABLE",
                $"Error de conectividad al verificar la vinculacion de base de datos del tenant {tenantId}.",
                ex);
        }
        finally
        {
            semaphore.Release();
        }
    }

    internal static long ComputeAdvisoryLockKey(Guid tenantId, long salt)
    {
        var bytes = tenantId.ToByteArray();
        var high = BitConverter.ToInt64(bytes, 0);
        var low = BitConverter.ToInt64(bytes, 8);
        return high ^ low ^ salt;
    }

    private static async Task AcquireAdvisoryLockBoundedAsync(
        NpgsqlConnection lockConn,
        long lockKey,
        Guid tenantId,
        TimeSpan lockBudget,
        CancellationToken cancellationToken)
    {
        var deadlineUtc = DateTimeOffset.UtcNow.Add(lockBudget);
        while (true)
        {
            await using (var lockCmd = lockConn.CreateCommand())
            {
                lockCmd.CommandText = "SELECT pg_try_advisory_lock(@key);";
                lockCmd.Parameters.AddWithValue("key", lockKey);
                var result = await lockCmd.ExecuteScalarAsync(cancellationToken);
                if (result is bool acquired && acquired)
                {
                    return;
                }
            }

            if (DateTimeOffset.UtcNow >= deadlineUtc)
            {
                throw new TenantDatabaseUnavailableException(
                    tenantId,
                    "IDENTITY_PREPARATION_BUSY",
                    "La base de datos del tenant se encuentra en preparacion concurrente; reintenta.");
            }

            await Task.Delay(TimeSpan.FromMilliseconds(100), cancellationToken);
        }
    }

    private static async Task ReleaseAdvisoryLockBestEffortAsync(NpgsqlConnection lockConn, long lockKey)
    {
        try
        {
            await using var unlockCmd = lockConn.CreateCommand();
            unlockCmd.CommandText = "SELECT pg_advisory_unlock(@key);";
            unlockCmd.Parameters.AddWithValue("key", lockKey);
            await unlockCmd.ExecuteNonQueryAsync(CancellationToken.None);
        }
        catch
        {
            // La conexion se cerrara y liberara el advisory lock de sesion automaticamente.
        }
    }

    private static async Task<List<(string Schema, string Name)>> ListUserTablesAsync(
        NpgsqlConnection conn,
        CancellationToken cancellationToken)
    {
        const string sql = """
            SELECT table_schema, table_name
            FROM information_schema.tables
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
              AND table_type = 'BASE TABLE'
            ORDER BY table_schema, table_name;
            """;

        var list = new List<(string Schema, string Name)>();
        await using var cmd = new NpgsqlCommand(sql, conn);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add((reader.GetString(0), reader.GetString(1)));
        }

        return list;
    }

    private static bool HasTenantMetadataTable(IReadOnlyCollection<(string Schema, string Name)> tables) =>
        tables.Any(t =>
            string.Equals(t.Schema, "identity", StringComparison.Ordinal) &&
            string.Equals(t.Name, "tenant_metadata", StringComparison.Ordinal));

    private static void ValidateNoForeignSchemasOrTables(
        IReadOnlyCollection<(string Schema, string Name)> tables,
        Guid tenantId)
    {
        foreach (var (schema, name) in tables)
        {
            if (!string.Equals(schema, "identity", StringComparison.Ordinal) ||
                !ExpectedIdentityTables.Contains(name))
            {
                throw new TenantDatabaseUnavailableException(
                    tenantId,
                    "IDENTITY_UNKNOWN_DATABASE_SCHEMA",
                    "La base de datos destino contiene esquemas o tablas ajenas a saas-identity.");
            }
        }
    }

    private static async Task InitializeEmptyDatabaseTransactionallyAsync(
        NpgsqlConnection conn,
        TenantIdentityDbContext dbContext,
        Guid tenantId,
        DateTimeOffset utcNow,
        CancellationToken cancellationToken)
    {
        var migrator = dbContext.GetService<IMigrator>();
        var migrationScript = migrator.GenerateScript(
            fromMigration: null,
            toMigration: null,
            options: MigrationsSqlGenerationOptions.NoTransactions);

        await using var tx = await conn.BeginTransactionAsync(cancellationToken);
        await using (var migrationCmd = new NpgsqlCommand(migrationScript, conn, tx))
        {
            await migrationCmd.ExecuteNonQueryAsync(cancellationToken);
        }

        const string insertMetadataSql = """
            INSERT INTO identity.tenant_metadata (
                singleton_id,
                tenant_id,
                initialized_at_utc,
                initial_provisioning_request_id)
            VALUES (1, @tenantId, @initializedAtUtc, NULL);
            """;

        await using (var metaCmd = new NpgsqlCommand(insertMetadataSql, conn, tx))
        {
            metaCmd.Parameters.AddWithValue("tenantId", tenantId);
            metaCmd.Parameters.AddWithValue("initializedAtUtc", utcNow);
            await metaCmd.ExecuteNonQueryAsync(cancellationToken);
        }

        await tx.CommitAsync(cancellationToken);
    }

    private static async Task VerifyAndAdvanceBoundDatabaseAsync(
        NpgsqlConnection conn,
        TenantIdentityDbContext dbContext,
        IReadOnlyCollection<(string Schema, string Name)> existingTables,
        Guid tenantId,
        CancellationToken cancellationToken)
    {
        if (!HasTenantMetadataTable(existingTables))
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "IDENTITY_PARTIAL_PREPARATION_STATE",
                "La base de datos presenta tablas previas sin registro identity.tenant_metadata.");
        }

        var boundTenantId = await ReadBoundTenantIdAsync(conn, cancellationToken);
        if (boundTenantId is null)
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "IDENTITY_PARTIAL_PREPARATION_STATE",
                "La tabla identity.tenant_metadata esta vacia y no puede adoptarse sin vinculacion previa.");
        }

        if (boundTenantId.Value != tenantId)
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "TENANT_IDENTITY_MISMATCH",
                "La base de datos destino ya esta vinculada a otro tenant.");
        }

        var knownMigrations = dbContext.Database.GetMigrations().ToArray();
        var appliedMigrations = (await dbContext.Database.GetAppliedMigrationsAsync(cancellationToken)).ToArray();
        EnsureCompatibleMigrationHistory(knownMigrations, appliedMigrations, tenantId);

        var pending = (await dbContext.Database.GetPendingMigrationsAsync(cancellationToken)).ToArray();
        if (pending.Length > 0)
        {
            await dbContext.Database.MigrateAsync(cancellationToken);
        }
    }

    private static async Task VerifyPostMigrationStateAsync(
        NpgsqlConnection conn,
        TenantIdentityDbContext dbContext,
        Guid tenantId,
        CancellationToken cancellationToken)
    {
        var knownMigrations = dbContext.Database.GetMigrations().ToArray();
        var appliedMigrations = (await dbContext.Database.GetAppliedMigrationsAsync(cancellationToken)).ToArray();
        var pendingMigrations = (await dbContext.Database.GetPendingMigrationsAsync(cancellationToken)).ToArray();

        EnsureCompatibleMigrationHistory(knownMigrations, appliedMigrations, tenantId);

        if (pendingMigrations.Length > 0 ||
            knownMigrations.Length == 0 ||
            appliedMigrations.Length != knownMigrations.Length)
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "IDENTITY_MIGRATIONS_INCOMPLETE",
                "Las migraciones de identidad no dejaron la base de datos en un estado completo.");
        }

        var finalTables = await ListUserTablesAsync(conn, cancellationToken);
        ValidateNoForeignSchemasOrTables(finalTables, tenantId);

        var presentNames = finalTables
            .Where(t => string.Equals(t.Schema, "identity", StringComparison.Ordinal))
            .Select(t => t.Name)
            .ToHashSet(StringComparer.Ordinal);

        if (!ExpectedIdentityTables.IsSubsetOf(presentNames))
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "IDENTITY_SCHEMA_VERIFICATION_FAILED",
                "Faltan tablas obligatorias del esquema identity tras la preparacion.");
        }

        var boundTenantId = await ReadBoundTenantIdAsync(conn, cancellationToken);
        if (boundTenantId != tenantId)
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "TENANT_IDENTITY_MISMATCH",
                "La verificacion posterior de metadata no coincide con el tenant esperado.");
        }
    }

    private static void EnsureCompatibleMigrationHistory(
        IReadOnlyList<string> knownMigrations,
        IReadOnlyList<string> appliedMigrations,
        Guid tenantId)
    {
        if (knownMigrations.Count == 0 ||
            appliedMigrations.Count == 0 ||
            appliedMigrations.Count > knownMigrations.Count)
        {
            throw new TenantDatabaseUnavailableException(
                tenantId,
                "IDENTITY_INCOMPATIBLE_MIGRATION_HISTORY",
                "El historial de migraciones de la base de datos no es compatible con esta version de saas-identity.");
        }

        for (var i = 0; i < appliedMigrations.Count; i++)
        {
            if (!string.Equals(appliedMigrations[i], knownMigrations[i], StringComparison.Ordinal))
            {
                throw new TenantDatabaseUnavailableException(
                    tenantId,
                    "IDENTITY_INCOMPATIBLE_MIGRATION_HISTORY",
                    "El historial de migraciones aplicadas diverge de esta version de saas-identity.");
            }
        }
    }

    private static async Task<Guid?> ReadBoundTenantIdAsync(
        NpgsqlConnection conn,
        CancellationToken cancellationToken)
    {
        const string sql = """
            SELECT tenant_id
            FROM identity.tenant_metadata
            WHERE singleton_id = 1;
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        var scalar = await cmd.ExecuteScalarAsync(cancellationToken);
        return scalar is Guid tid && tid != Guid.Empty ? tid : null;
    }
}
