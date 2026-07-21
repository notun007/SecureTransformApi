using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using SecureTransformApi.Options;
using SecureTransformApi.Security;

namespace SecureTransformApi.Services.Cryptography;

public sealed class AesGcmSecureTransformService : ISecureTransformService
{
    private const byte PayloadVersion = 1;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int HeaderSize = 1 + NonceSize + TagSize;
    private const string ApplicationContext = "SecureTransformApi:v1";

    private readonly byte[] _key;

    public AesGcmSecureTransformService(IOptions<EncryptionOptions> options)
    {
        _key = SecretKeyDecoder.DecodeBase64(
            options.Value.KeyBase64,
            "Encryption:KeyBase64",
            expectedBytes: 32);
    }

    public string Encrypt(string plainText)
    {
        ArgumentException.ThrowIfNullOrEmpty(plainText);
        return EncryptInternal(plainText, BuildAssociatedData(userId: null));
    }

    public string Decrypt(string encryptedText)
    {
        ArgumentException.ThrowIfNullOrEmpty(encryptedText);
        return DecryptInternal(encryptedText, BuildAssociatedData(userId: null));
    }

    public string EncryptForUser(string userId, string plainText)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentException.ThrowIfNullOrEmpty(plainText);
        return EncryptInternal(plainText, BuildAssociatedData(userId));
    }

    public string DecryptForUser(string userId, string encryptedText)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        ArgumentException.ThrowIfNullOrEmpty(encryptedText);
        return DecryptInternal(encryptedText, BuildAssociatedData(userId));
    }

    private string EncryptInternal(string plainText, byte[] associatedData)
    {
        var plainBytes = Encoding.UTF8.GetBytes(plainText);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipherBytes = new byte[plainBytes.Length];
        var tag = new byte[TagSize];

        using var aesGcm = new AesGcm(_key, TagSize);
        aesGcm.Encrypt(nonce, plainBytes, cipherBytes, tag, associatedData);

        var payload = new byte[HeaderSize + cipherBytes.Length];
        payload[0] = PayloadVersion;
        nonce.CopyTo(payload.AsSpan(1, NonceSize));
        tag.CopyTo(payload.AsSpan(1 + NonceSize, TagSize));
        cipherBytes.CopyTo(payload.AsSpan(HeaderSize));

        return Convert.ToBase64String(payload);
    }

    private string DecryptInternal(string encryptedText, byte[] associatedData)
    {
        byte[] payload;

        try
        {
            payload = Convert.FromBase64String(encryptedText);
        }
        catch (FormatException exception)
        {
            throw new CryptographicException("EncryptedText is not valid Base64.", exception);
        }

        if (payload.Length < HeaderSize)
        {
            throw new CryptographicException("EncryptedText is too short or malformed.");
        }

        if (payload[0] != PayloadVersion)
        {
            throw new CryptographicException("EncryptedText uses an unsupported payload version.");
        }

        var nonce = payload.AsSpan(1, NonceSize);
        var tag = payload.AsSpan(1 + NonceSize, TagSize);
        var cipherBytes = payload.AsSpan(HeaderSize);
        var plainBytes = new byte[cipherBytes.Length];

        using var aesGcm = new AesGcm(_key, TagSize);
        aesGcm.Decrypt(nonce, cipherBytes, tag, plainBytes, associatedData);

        return Encoding.UTF8.GetString(plainBytes);
    }

    private static byte[] BuildAssociatedData(string? userId)
    {
        var value = userId is null
            ? ApplicationContext
            : $"{ApplicationContext}|UserId:{userId}";

        return Encoding.UTF8.GetBytes(value);
    }
}
