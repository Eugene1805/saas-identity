using System.Text;

namespace Saas.Identity.Infrastructure.Email;

public sealed class EmailOptions
{
    public const string SectionName = "Email";

    public string Mode { get; init; } = "LogOnly";
    public string FromAddress { get; init; } = "no-reply@vital.demo";
    public string FromName { get; init; } = "Vital Identidad";
    public string SmtpHost { get; init; } = string.Empty;
    public int SmtpPort { get; init; } = 587;
    public bool EnableSsl { get; init; } = true;
    public string Username { get; init; } = string.Empty;
    public string Password { get; init; } = string.Empty;
    public string PasswordFilePath { get; init; } = string.Empty;
    public bool SimulateFailure { get; init; }

    public string ResolvePassword()
    {
        if (!string.IsNullOrWhiteSpace(PasswordFilePath))
        {
            var rawPath = PasswordFilePath.Trim();
            if (rawPath.Contains("..", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Email:PasswordFilePath no debe contener '..'.");
            }

            var fullPath = Path.GetFullPath(rawPath);
            if (!File.Exists(fullPath))
            {
                throw new InvalidOperationException("El archivo configurado en Email:PasswordFilePath no existe.");
            }

            return File.ReadAllText(fullPath, Encoding.UTF8).TrimEnd('\r', '\n');
        }

        return Password;
    }

    public void Validate(bool isProduction)
    {
        if (!string.IsNullOrWhiteSpace(PasswordFilePath))
        {
            _ = ResolvePassword();
        }

        if (!isProduction)
        {
            return;
        }

        if (!string.Equals(Mode, "Smtp", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "En Production, Email:Mode debe ser 'Smtp' (LogOnly no esta permitido).");
        }

        if (string.IsNullOrWhiteSpace(SmtpHost) || string.IsNullOrWhiteSpace(FromAddress))
        {
            throw new InvalidOperationException(
                "En Production, Email:SmtpHost y Email:FromAddress son obligatorios.");
        }

        if (SmtpPort is < 1 or > 65535)
        {
            throw new InvalidOperationException("Email:SmtpPort debe estar entre 1 y 65535.");
        }

        if (!EnableSsl)
        {
            throw new InvalidOperationException(
                "En Production, Email:EnableSsl debe ser true para proteger credenciales temporales.");
        }
    }
}
