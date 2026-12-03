using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Saas.Contracts.PlatformIdentity.V1;
using Saas.Identity.Application.Ports;
using Saas.Identity.Application.UseCases.Auth;
using Saas.Identity.Application.UseCases.Directory;
using Saas.Identity.Application.UseCases.Metrics;
using Saas.Identity.Application.UseCases.Provisioning;
using Saas.Identity.Application.UseCases.Staff;
using Saas.Identity.Infrastructure.Email;
using Saas.Identity.Infrastructure.Persistence;
using Saas.Identity.Infrastructure.Persistence.Repositories;
using Saas.Identity.Infrastructure.Persistence.Tenancy;
using Saas.Identity.Infrastructure.Platform;
using Saas.Identity.Infrastructure.Security;

namespace Saas.Identity.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddIdentityInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration,
        bool isProduction = false)
    {
        var tenantDbSection = configuration.GetSection(TenantDatabasesOptions.SectionName);
        services.Configure<TenantDatabasesOptions>(tenantDbSection);
        var tenantDbOptions = tenantDbSection.Get<TenantDatabasesOptions>() ?? new TenantDatabasesOptions();

        var globalDbSection = configuration.GetSection(GlobalDatabaseOptions.SectionName);
        services.Configure<GlobalDatabaseOptions>(globalDbSection);
        var globalDbOptions = globalDbSection.Get<GlobalDatabaseOptions>() ?? new GlobalDatabaseOptions();

        var globalConnectionString = globalDbOptions.ResolveAndValidateConnectionString(
            configuration,
            tenantDbOptions,
            isProduction);

        services.AddDbContextFactory<GlobalIdentityDbContext>(options =>
            options.UseNpgsql(
                globalConnectionString,
                npgsql => npgsql
                    .MigrationsHistoryTable("__EFMigrationsHistory", "identity")
                    .EnableRetryOnFailure()));

        var jwtSection = configuration.GetSection(JwtOptions.SectionName);
        if (!string.IsNullOrWhiteSpace(jwtSection["SigningKey"]))
        {
            throw new InvalidOperationException(
                "La configuración heredada Jwt:SigningKey (HS256) ya no es admitida. Configura Jwt:PrivateKeyPem (o Jwt:PrivateKeyPemPath) para RS256 y Jwt:RefreshTokenHmacKey para refresh tokens.");
        }

        services.Configure<JwtOptions>(jwtSection);
        var jwtOptions = jwtSection.Get<JwtOptions>() ?? new JwtOptions();
        var jwtCryptoMaterial = JwtCryptoMaterial.Create(jwtOptions);
        services.AddSingleton(jwtCryptoMaterial);

        var platformSection = configuration.GetSection(PlatformOptions.SectionName);
        services.Configure<PlatformOptions>(platformSection);
        var platformOptions = platformSection.Get<PlatformOptions>() ?? new PlatformOptions();

        var emailSection = configuration.GetSection(EmailOptions.SectionName);
        services.Configure<EmailOptions>(emailSection);
        var emailOptions = emailSection.Get<EmailOptions>() ?? new EmailOptions();
        emailOptions.Validate(isProduction);

        var bootstrapSection = configuration.GetSection(SuperAdminBootstrapOptions.SectionName);
        services.Configure<SuperAdminBootstrapOptions>(bootstrapSection);
        var bootstrapOptions = bootstrapSection.Get<SuperAdminBootstrapOptions>() ?? new SuperAdminBootstrapOptions();
        if (bootstrapOptions.Enabled)
        {
            _ = bootstrapOptions.ValidateAndReadPassword();
        }

        services.AddSingleton<PostgreSqlTlsTrustResolver>();
        services.AddSingleton<ITenantConnectionResolver, TenantConnectionResolver>();
        services.AddSingleton<TenantDataSourcePool>();
        services.AddSingleton<ITenantDbContextFactory, NpgsqlTenantDbContextFactory>();
        services.AddSingleton<ITenantDatabaseMigratorPort, EfTenantDatabaseMigrator>();

        services.AddSingleton<IClockPort, SystemClockAdapter>();
        services.AddSingleton<IPasswordHasherPort, Pbkdf2PasswordHasherAdapter>();
        services.AddSingleton<ITemporaryPasswordGeneratorPort, TemporaryPasswordGeneratorAdapter>();
        services.AddSingleton<ITemporaryPasswordDeliveryPort, SmtpTemporaryPasswordDeliveryAdapter>();
        services.AddSingleton<ITokenIssuerPort>(sp =>
            new JwtTokenIssuerAdapter(sp.GetRequiredService<JwtCryptoMaterial>()));

        services.AddScoped<IAccountRepository, EfAccountRepository>();
        services.AddScoped<IRefreshTokenRepository, EfRefreshTokenRepository>();
        services.AddScoped<IProvisioningRecordRepository, EfProvisioningRecordRepository>();
        services.AddScoped<IPlatformAccountMetricsRepository, EfPlatformAccountMetricsRepository>();

        if (string.Equals(platformOptions.Mode, "Grpc", StringComparison.OrdinalIgnoreCase))
        {
            var serviceKey = platformOptions.ResolveInternalServiceKey();
            if (string.IsNullOrWhiteSpace(serviceKey) ||
                Encoding.UTF8.GetByteCount(serviceKey) < 16)
            {
                throw new InvalidOperationException(
                    "Platform:InternalServiceKey (o InternalServiceKeyFilePath) debe tener al menos 16 bytes UTF-8 cuando Platform:Mode=Grpc.");
            }

            services.AddSingleton(sp =>
            {
                var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("PlatformGrpcChannel");
                var channel = GrpcTlsChannelFactory.CreateChannel(
                    platformOptions.GrpcAddress,
                    platformOptions.ServerCaCertificatePath,
                    logger);
                return new TenantAccessService.TenantAccessServiceClient(channel);
            });
            services.AddScoped<ITenantAccessStatePort, GrpcTenantAccessStateAdapter>();
        }
        else
        {
            services.AddScoped<ITenantAccessStatePort, LocalTenantAccessStateAdapter>();
        }

        services.AddScoped<IdentityDbInitializer>();

        services.AddScoped<LoginClinicUseCase>();
        services.AddScoped<LoginPlatformUseCase>();
        services.AddScoped<RefreshSessionUseCase>();
        services.AddScoped<LogoutUseCase>();
        services.AddScoped<GetCurrentAccountUseCase>();
        services.AddScoped<ChangePasswordUseCase>();
        services.AddScoped<ProvisionInitialClinicAdminUseCase>();

        services.AddScoped<GetAccountAuthorizationContextUseCase>();
        services.AddScoped<GetSpecialistUseCase>();

        services.AddScoped<ListTenantStaffUseCase>();
        services.AddScoped<CreateStaffUseCase>();
        services.AddScoped<UpdateStaffRoleUseCase>();
        services.AddScoped<UpdateStaffStatusUseCase>();
        services.AddScoped<UpdateAuxiliaryLinksUseCase>();
        services.AddScoped<GetPlatformEnabledAccountsMetricUseCase>();

        return services;
    }
}
