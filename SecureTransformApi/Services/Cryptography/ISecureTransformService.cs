namespace SecureTransformApi.Services.Cryptography;

public interface ISecureTransformService
{
    string Encrypt(string plainText);

    string Decrypt(string encryptedText);

    string EncryptForUser(string userId, string plainText);

    string DecryptForUser(string userId, string encryptedText);
}
