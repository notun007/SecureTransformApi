using System.Buffers.Binary;

namespace SecureTransformApi.Security;

public static class PasswordHashValidator
{
    private const byte IdentityV2Marker = 0x00;
    private const byte IdentityV3Marker = 0x01;

    public static bool IsValid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        byte[] decoded;

        try
        {
            decoded = Convert.FromBase64String(value.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        if (decoded.Length == 0)
        {
            return false;
        }

        return decoded[0] switch
        {
            IdentityV2Marker => decoded.Length == 49,
            IdentityV3Marker => IsValidIdentityV3Hash(decoded),
            _ => false
        };
    }

    private static bool IsValidIdentityV3Hash(byte[] decoded)
    {
        // Format: marker (1) + PRF (4) + iterations (4) + salt length (4)
        //         + salt + subkey.
        if (decoded.Length < 13)
        {
            return false;
        }

        var iterationCount = BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(5, 4));
        var saltLength = BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(9, 4));

        if (iterationCount == 0 || saltLength < 16 || saltLength > int.MaxValue)
        {
            return false;
        }

        var subkeyLength = decoded.Length - 13L - saltLength;
        return subkeyLength >= 16;
    }
}
