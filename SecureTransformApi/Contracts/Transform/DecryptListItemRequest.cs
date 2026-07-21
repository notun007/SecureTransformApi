using System.ComponentModel.DataAnnotations;

namespace SecureTransformApi.Contracts.Transform;

public sealed record DecryptListItemRequest(
    [Required, MinLength(1), MaxLength(256)] string UserId,
    [Required, MinLength(1)] string EncryptedText);
