namespace SecureTransformApi.Contracts.Transform;

public sealed record DecryptListItemResponse(
    string UserId,
    string PlainText);
