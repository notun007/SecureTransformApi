using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using SecureTransformApi.Exceptions;
using SecureTransformApi.Options;
using SecureTransformApi.Security;
using SecureTransformApi.Services.Authentication;
using SecureTransformApi.Services.Cryptography;

var builder = WebApplication.CreateBuilder(args);

// ---------------------------------------------------------
// Credential Configuration
// ---------------------------------------------------------
builder.Services
.AddOptions<CredentialOptions>()
.Bind(builder.Configuration.GetSection(CredentialOptions.SectionName))
.Validate(
options => !string.IsNullOrWhiteSpace(options.UserId),
"Credentials:UserId is required.")
.Validate(
options => !string.IsNullOrWhiteSpace(options.PasswordHash),
"Credentials:PasswordHash is required.")
.Validate(
options => PasswordHashValidator.IsValid(options.PasswordHash),
"Credentials:PasswordHash must be a valid ASP.NET Core Identity password hash. Do not put the plaintext password in PasswordHash.")
.ValidateOnStart();

// ---------------------------------------------------------
// JWT Configuration
// ---------------------------------------------------------
builder.Services
.AddOptions<JwtOptions>()
.Bind(builder.Configuration.GetSection(JwtOptions.SectionName))
.Validate(
options => !string.IsNullOrWhiteSpace(options.Issuer),
"Jwt:Issuer is required.")
.Validate(
options => !string.IsNullOrWhiteSpace(options.Audience),
"Jwt:Audience is required.")
.Validate(
options => options.ExpirationMinutes is >= 1 and <= 1440,
"Jwt:ExpirationMinutes must be between 1 and 1440.")
.Validate(
options => SecretKeyDecoder.IsValidBase64Key(
options.SigningKeyBase64,
minimumBytes: 32),
"Jwt:SigningKeyBase64 must be a Base64-encoded key of at least 32 bytes.")
.ValidateOnStart();

// ---------------------------------------------------------
// Encryption Configuration
// ---------------------------------------------------------
builder.Services
.AddOptions<EncryptionOptions>()
.Bind(builder.Configuration.GetSection(EncryptionOptions.SectionName))
.Validate(
options => SecretKeyDecoder.IsExactBase64Key(
options.KeyBase64,
expectedBytes: 32),
"Encryption:KeyBase64 must be a Base64-encoded 32-byte AES-256 key.")
.ValidateOnStart();

// ---------------------------------------------------------
// Read JWT configuration
// ---------------------------------------------------------
var jwtOptions = builder.Configuration
.GetRequiredSection(JwtOptions.SectionName)
.Get<JwtOptions>()
?? throw new InvalidOperationException(
"JWT configuration is missing.");

// Decode JWT signing key
var jwtSigningKey = SecretKeyDecoder.DecodeBase64(
jwtOptions.SigningKeyBase64,
"Jwt:SigningKeyBase64",
minimumBytes: 32);

// ---------------------------------------------------------
// Authentication
// ---------------------------------------------------------
builder.Services
.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
.AddJwtBearer(options =>
{
    options.RequireHttpsMetadata =
    !builder.Environment.IsDevelopment();

    options.SaveToken = false;

    options.TokenValidationParameters =
        new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtOptions.Issuer,

            ValidateAudience = true,
            ValidAudience = jwtOptions.Audience,

            ValidateIssuerSigningKey = true,
            IssuerSigningKey =
                new SymmetricSecurityKey(jwtSigningKey),

            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,

            ClockSkew = TimeSpan.FromSeconds(30)
        };
});

// ---------------------------------------------------------
// Authorization
// ---------------------------------------------------------
builder.Services.AddAuthorization();

// ---------------------------------------------------------
// Rate Limiting
// ---------------------------------------------------------
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode =
    StatusCodes.Status429TooManyRequests;

options.AddFixedWindowLimiter(
    "login",
    limiterOptions =>
    {
        limiterOptions.PermitLimit = 5;
        limiterOptions.Window =
            TimeSpan.FromMinutes(1);

        limiterOptions.QueueLimit = 0;
        limiterOptions.AutoReplenishment = true;
    });

});

// ---------------------------------------------------------
// Dependency Injection
// ---------------------------------------------------------
builder.Services.AddScoped<
IAuthenticationService,
AuthenticationService>();

builder.Services.AddSingleton<
ISecureTransformService,
AesGcmSecureTransformService>();

builder.Services.AddSingleton<
IAesCbcSecureTransformService,
AesCbcSecureTransformService>();

// ---------------------------------------------------------
// Exception Handling
// ---------------------------------------------------------
builder.Services.AddExceptionHandler<
GlobalExceptionHandler>();

builder.Services.AddProblemDetails();

// ---------------------------------------------------------
// Controllers
// ---------------------------------------------------------
builder.Services.AddControllers();

// ---------------------------------------------------------
// Swagger
// ---------------------------------------------------------
builder.Services.AddEndpointsApiExplorer();

builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc(
    "v1",
    new OpenApiInfo
    {
        Title = "SecureTransformApi",
        Version = "v1",
        Description =
    "JWT-protected AES-256-GCM text encryption and decryption API."
    });


options.AddSecurityDefinition(
    "Bearer",
    new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description =
            "Enter the JWT access token returned by POST /api/auth/login."
    });

    options.AddSecurityRequirement(
        new OpenApiSecurityRequirement
        {
        {
            new OpenApiSecurityScheme
            {
                Reference =
                    new OpenApiReference
                    {
                        Type =
                            ReferenceType.SecurityScheme,
                        Id = "Bearer"
                    }
            },
            Array.Empty<string>()
        }
        });

});

var app = builder.Build();

// ---------------------------------------------------------
// Global Exception Handler
// ---------------------------------------------------------
app.UseExceptionHandler();

// ---------------------------------------------------------
// Swagger
// Enabled for UAT / IIS testing
// ---------------------------------------------------------
app.UseSwagger();

app.UseSwaggerUI(options =>
{
    options.SwaggerEndpoint(
    "/swagger/v1/swagger.json",
    "SecureTransformApi v1");

options.RoutePrefix = "swagger";

});

// ---------------------------------------------------------
// Middleware Pipeline
// ---------------------------------------------------------
app.UseHttpsRedirection();

app.UseRateLimiter();

app.UseAuthentication();

app.UseAuthorization();

// ---------------------------------------------------------
// Controllers
// ---------------------------------------------------------
app.MapControllers();

// ---------------------------------------------------------
// Health Check
// ---------------------------------------------------------
app.MapGet(
"/health",
() =>
Results.Ok(
new
{
    status = "Healthy",
    service = "SecureTransformApi",
    utcTime = DateTimeOffset.UtcNow
}))
.AllowAnonymous()
.WithTags("Health");

app.Run();

public partial class Program
{
}

