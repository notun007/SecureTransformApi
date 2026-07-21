namespace SecureTransformApi.Contracts.Transform;

public sealed record EncryptListItemResponse(
    string UserId,
    string EncryptedText);
