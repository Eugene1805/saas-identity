using System.Text;
using Saas.Identity.Domain.Policies;

namespace Saas.Identity.Infrastructure.Security;

public sealed class SuperAdminBootstrapOptions
{
    public const string SectionName = "SuperAdminBootstrap";

    public bool Enabled { get; init; }
    public string Email { get; init; } = "superadmin@vital.demo";
    public string FullName { get; init; } = "Operador Plataforma SaaS";
    public string PasswordFilePath { get; init; } = string.Empty;
    public bool MustChangePassword { get; init; } = true;

    public string ValidateAndReadPassword()
    {
        if (string.IsNullOrWhiteSpace(Email) || !Email.Contains('@', StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "SuperAdminBootstrap:Email debe ser un correo electronico valido cuando esta habilitado.");
        }

        if (string.IsNullOrWhiteSpace(FullName))
        {
            throw new InvalidOperationException(
                "SuperAdminBootstrap:FullName es obligatorio cuando SuperAdminBootstrap esta habilitado.");
        }

        if (string.IsNullOrWhiteSpace(PasswordFilePath) || PasswordFilePath.Contains("..", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "SuperAdminBootstrap:PasswordFilePath debe apuntar a un archivo secreto externo sin traversal '..'.");
        }

        var fullPath = Path.GetFullPath(PasswordFilePath.Trim());
        if (!File.Exists(fullPath))
        {
            throw new InvalidOperationException(
                "El archivo especificado en SuperAdminBootstrap:PasswordFilePath no existe.");
        }

        var password = File.ReadAllText(fullPath, Encoding.UTF8).TrimEnd('\r', '\n');
        var policyResult = PasswordPolicy.Validate(password);
        if (policyResult.IsFailure)
        {
            throw new InvalidOperationException(
                $"La contrasena inicial de SuperAdminBootstrap incumple PasswordPolicy: {policyResult.Error.Message}");
        }

        return password;
    }
}
