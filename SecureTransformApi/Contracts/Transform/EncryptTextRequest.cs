using System.ComponentModel.DataAnnotations;

namespace SecureTransformApi.Contracts.Transform;

public sealed record EncryptTextRequest(
    [Required, MinLength(1)] string PlainText);
