using System.ComponentModel.DataAnnotations;

namespace SecureTransformApi.Contracts.Transform;

public sealed record EncryptListItemRequest(
    [Required, MinLength(1), MaxLength(256)] string Key,
    [Required, MinLength(1)] string PlainText);
