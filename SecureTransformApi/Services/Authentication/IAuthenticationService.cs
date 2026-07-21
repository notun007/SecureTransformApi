using SecureTransformApi.Contracts.Auth;

namespace SecureTransformApi.Services.Authentication;

public interface IAuthenticationService
{
    LoginResponse? Authenticate(string userId, string password);
}
