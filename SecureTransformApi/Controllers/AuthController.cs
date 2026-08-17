using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SecureTransformApi.Contracts.Auth;
using SecureTransformApi.Services.Authentication;

namespace SecureTransformApi.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController : ControllerBase
{
    private readonly IAuthenticationService _authenticationService;

    public AuthController(IAuthenticationService authenticationService)
    {
        _authenticationService = authenticationService;
    }

    [AllowAnonymous]
    [EnableRateLimiting("login")]
    [HttpPost("login")]
    [ProducesResponseType<LoginResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    public ActionResult<LoginResponse> Login(LoginRequest request)
    {
        var response = _authenticationService.Authenticate(request.UserId, request.Password);

        if (response is null)
        {
            return Unauthorized(new ProblemDetails
            {
                Status = StatusCodes.Status401Unauthorized,
                Title = "Authentication failed",
                Detail = "The supplied user ID or password is invalid."
            });
        }

        #region Sample Password
        var hasher = new PasswordHasher<object>();

        string hash = hasher.HashPassword(
            new object(), "!^$76leg*&^%43@56#$#$%"
        //new object(), "ibanklegacy@2#$3@5!@"
        );
        #endregion


        return Ok(response);
    }
}
