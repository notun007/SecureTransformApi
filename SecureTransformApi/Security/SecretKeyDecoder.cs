namespace SecureTransformApi.Security;

public static class SecretKeyDecoder
{
    public static byte[] DecodeBase64(
        string? value,
        string settingName,
        int? expectedBytes = null,
        int? minimumBytes = null)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException(
                $"Configuration value '{settingName}' is missing or empty. " +
                "Configure it through .NET User Secrets, an environment variable, " +
                "or the appropriate appsettings file.");
        }

        byte[] decodedBytes;

        try
        {
            decodedBytes = Convert.FromBase64String(value.Trim());
        }
        catch (FormatException exception)
        {
            throw new InvalidOperationException(
                $"Configuration value '{settingName}' is not valid Base64.",
                exception);
        }

        if (expectedBytes.HasValue && decodedBytes.Length != expectedBytes.Value)
        {
            throw new InvalidOperationException(
                $"Configuration value '{settingName}' must decode to exactly " +
                $"{expectedBytes.Value} bytes, but it decoded to {decodedBytes.Length} bytes.");
        }

        if (minimumBytes.HasValue && decodedBytes.Length < minimumBytes.Value)
        {
            throw new InvalidOperationException(
                $"Configuration value '{settingName}' must decode to at least " +
                $"{minimumBytes.Value} bytes, but it decoded to {decodedBytes.Length} bytes.");
        }

        return decodedBytes;
    }

    public static bool IsValidBase64Key(string? value, int minimumBytes)
    {
        return TryDecode(value, out var bytes) && bytes.Length >= minimumBytes;
    }

    public static bool IsExactBase64Key(string? value, int expectedBytes)
    {
        return TryDecode(value, out var bytes) && bytes.Length == expectedBytes;
    }

    private static bool TryDecode(string? value, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();

        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        try
        {
            bytes = Convert.FromBase64String(value.Trim());
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
