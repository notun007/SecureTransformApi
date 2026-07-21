namespace SecureTransformApi.Options;

public sealed class CredentialOptions
{
    public const string SectionName = "Credentials";

    public string UserId { get; init; } = string.Empty;

    public string PasswordHash { get; init; } = string.Empty;
}
