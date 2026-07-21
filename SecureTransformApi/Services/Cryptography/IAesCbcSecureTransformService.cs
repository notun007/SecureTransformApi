namespace SecureTransformApi.Services.Cryptography
{
    public interface IAesCbcSecureTransformService
    {
        string Encrypt(string plainText);

        string Decrypt(string encryptedText);

        //string EncryptMany(string userId, string plainText);

        //string DecryptMany(string userId, string encryptedText);
    }
}
