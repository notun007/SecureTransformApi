using System.ComponentModel.DataAnnotations;

namespace SecureTransformApi.Contracts.Auth;

public sealed record LoginRequest(
    [Required, MaxLength(128)] string UserId,
    [Required, MaxLength(512)] string Password);
