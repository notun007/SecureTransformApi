using System.ComponentModel.DataAnnotations;

namespace SecureTransformApi.Contracts.Transform;

public sealed record DecryptTextRequest(
    [Required, MinLength(1)] string EncryptedText);
