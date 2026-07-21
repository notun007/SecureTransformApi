using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SecureTransformApi.Contracts.Auth;
using SecureTransformApi.Options;
using SecureTransformApi.Security;

namespace SecureTransformApi.Services.Authentication;

public sealed class AuthenticationService : IAuthenticationService
{
    private readonly CredentialOptions _credentials;
    private readonly JwtOptions _jwtOptions;
    private readonly ILogger<AuthenticationService> _logger;
    private readonly PasswordHasher<string> _passwordHasher = new();
    private readonly SigningCredentials _signingCredentials;

    public AuthenticationService(
        IOptions<CredentialOptions> credentials,
        IOptions<JwtOptions> jwtOptions,
        ILogger<AuthenticationService> logger)
    {
        _credentials = credentials.Value;
        _jwtOptions = jwtOptions.Value;
        _logger = logger;

        var signingKey = new SymmetricSecurityKey(
            SecretKeyDecoder.DecodeBase64(
                _jwtOptions.SigningKeyBase64,
                "Jwt:SigningKeyBase64",
                minimumBytes: 32));

        _signingCredentials = new SigningCredentials(
            signingKey,
            SecurityAlgorithms.HmacSha256);
    }

    public LoginResponse? Authenticate(string userId, string password)
    {
        if (!string.Equals(userId, _credentials.UserId, StringComparison.Ordinal))
        {
            return null;
        }

        PasswordVerificationResult verificationResult;

        try
        {
            verificationResult = _passwordHasher.VerifyHashedPassword(
                _credentials.UserId,
                _credentials.PasswordHash,
                password);
        }
        catch (FormatException exception)
        {
            _logger.LogError(
                exception,
                "Credentials:PasswordHash is not a valid ASP.NET Core Identity password hash.");
            return null;
        }

        if (verificationResult == PasswordVerificationResult.Failed)
        {
            return null;
        }

        var issuedAt = DateTimeOffset.UtcNow;
        var expiresAt = issuedAt.AddMinutes(_jwtOptions.ExpirationMinutes);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, _credentials.UserId),
            new Claim(ClaimTypes.Name, _credentials.UserId),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N"))
        };

        var token = new JwtSecurityToken(
            issuer: _jwtOptions.Issuer,
            audience: _jwtOptions.Audience,
            claims: claims,
            notBefore: issuedAt.UtcDateTime,
            expires: expiresAt.UtcDateTime,
            signingCredentials: _signingCredentials);

        return new LoginResponse(
            new JwtSecurityTokenHandler().WriteToken(token),
            "Bearer",
            expiresAt);
    }
}
