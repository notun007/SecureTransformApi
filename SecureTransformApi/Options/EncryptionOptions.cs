namespace SecureTransformApi.Options;

public sealed class EncryptionOptions
{
    public const string SectionName = "Encryption";

    public string KeyBase64 { get; init; } = string.Empty;
}
