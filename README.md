## JWT bearer package

The API references `Microsoft.AspNetCore.Authentication.JwtBearer` for JWT validation. If you copied only the source files instead of the complete project, install it with:

```bash
dotnet add SecureTransformApi/SecureTransformApi.csproj package Microsoft.AspNetCore.Authentication.JwtBearer --version 8.0.29
```

Then run `dotnet restore`.

# SecureTransformApi

A database-free ASP.NET Core 8 middleware API that authenticates one configured API user, returns a JWT access token, and provides authenticated AES-256-GCM encryption/decryption endpoints for individual strings and lists.

## Security design

- **Authentication:** one API credential stored outside source control.
- **Password storage:** ASP.NET Core Identity PBKDF2 password hash, not a plaintext password.
- **Access token:** short-lived HMAC-SHA256 JWT.
- **Encryption:** AES-256-GCM with a fresh 96-bit nonce for every encrypted value.
- **Integrity:** GCM authentication detects modified or invalid ciphertext.
- **Batch binding:** list ciphertext is cryptographically bound to its `UserId`. A different `UserId` cannot decrypt it.
- **Brute-force protection:** login is limited to five attempts per minute per API instance.
- **No database:** credentials and keys are supplied through .NET User Secrets, environment variables, or a production secret manager.

> Do not commit password hashes, JWT keys, or encryption keys to Git.

## Projects

- `SecureTransformApi`: the ASP.NET Core 8 Web API.
- `PasswordHashGenerator`: a small local console utility for generating the configured password hash.

## 1. Requirements

- .NET 8 SDK
- Visual Studio 2022, Visual Studio Code, Rider, or the `dotnet` CLI

## 2. Generate the password hash

From the solution directory:

```powershell
dotnet run --project .\PasswordHashGenerator\PasswordHashGenerator.csproj
```

Enter the user ID and password. Copy the generated hash.

The same exact user ID must be configured in both the hash generator and API settings because it is part of ASP.NET Core Identity password verification.

## 3. Generate cryptographic keys

Run this PowerShell command twice. Use one output for JWT signing and the other for AES encryption:

```powershell
[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
```

Use separate keys. Never reuse the JWT signing key as the encryption key.

## 4. Configure local secrets

From the solution directory:

```powershell
cd .\SecureTransformApi

dotnet user-secrets set "Credentials:UserId" "secure-api-user"
dotnet user-secrets set "Credentials:PasswordHash" "PASTE_GENERATED_PASSWORD_HASH"
dotnet user-secrets set "Jwt:SigningKeyBase64" "PASTE_FIRST_BASE64_KEY"
dotnet user-secrets set "Encryption:KeyBase64" "PASTE_SECOND_BASE64_KEY"
```

Issuer, audience, and token lifetime already have non-secret defaults in `appsettings.json`.

## 5. Run

```powershell
dotnet restore
dotnet run --project .\SecureTransformApi\SecureTransformApi.csproj
```

Open:

```text
https://localhost:7080/swagger
```

Use `POST /api/auth/login`, copy `accessToken`, click **Authorize**, and enter the token.

## 6. API endpoints

| Method | Route | Authentication | Purpose |
|---|---|---:|---|
| `GET` | `/health` | No | Health check |
| `POST` | `/api/auth/login` | No | Validate credentials and return JWT |
| `POST` | `/api/secure-transform/encrypt` | JWT | Encrypt one plaintext value |
| `POST` | `/api/secure-transform/decrypt` | JWT | Decrypt one encrypted value |
| `POST` | `/api/secure-transform/encrypt-list` | JWT | Encrypt up to 1,000 user/value items |
| `POST` | `/api/secure-transform/decrypt-list` | JWT | Decrypt up to 1,000 user/value items |

## 7. Request and response examples

### Login

Request:

```json
{
  "userId": "secure-api-user",
  "password": "your-password"
}
```

Response:

```json
{
  "accessToken": "eyJhbGciOiJIUzI1NiIs...",
  "tokenType": "Bearer",
  "expiresAtUtc": "2026-07-21T08:30:00+00:00"
}
```

Send the token on protected calls:

```http
Authorization: Bearer eyJhbGciOiJIUzI1NiIs...
```

### Encrypt one value

```json
{
  "plainText": "Sensitive information"
}
```

Response:

```json
{
  "encryptedText": "AQ...Base64..."
}
```

### Decrypt one value

```json
{
  "encryptedText": "AQ...Base64..."
}
```

Response:

```json
{
  "plainText": "Sensitive information"
}
```

### Encrypt a list

```json
[
  {
    "userId": "1001",
    "plainText": "First sensitive value"
  },
  {
    "userId": "1002",
    "plainText": "Second sensitive value"
  }
]
```

Response:

```json
[
  {
    "userId": "1001",
    "encryptedText": "AQ..."
  },
  {
    "userId": "1002",
    "encryptedText": "AQ..."
  }
]
```

### Decrypt a list

Use the same `UserId` that was used during list encryption:

```json
[
  {
    "userId": "1001",
    "encryptedText": "AQ..."
  },
  {
    "userId": "1002",
    "encryptedText": "AQ..."
  }
]
```

Response:

```json
[
  {
    "userId": "1001",
    "plainText": "First sensitive value"
  },
  {
    "userId": "1002",
    "plainText": "Second sensitive value"
  }
]
```

## 8. Production environment variables

ASP.NET Core maps double underscores to configuration separators:

```text
Credentials__UserId
Credentials__PasswordHash
Jwt__Issuer
Jwt__Audience
Jwt__SigningKeyBase64
Jwt__ExpirationMinutes
Encryption__KeyBase64
```

Store these in Azure Key Vault, AWS Secrets Manager, Kubernetes Secrets, Docker Secrets, or the hosting platform's protected secret store. Do not put them in `appsettings.Production.json`.

## 9. Docker example

Build:

```powershell
docker build -t secure-transform-api .
```

Run by passing secrets as protected environment values:

```powershell
docker run --rm -p 8080:8080 `
  -e Credentials__UserId="secure-api-user" `
  -e Credentials__PasswordHash="PASTE_HASH" `
  -e Jwt__Issuer="SecureTransformApi" `
  -e Jwt__Audience="SecureTransformApi.Clients" `
  -e Jwt__SigningKeyBase64="PASTE_JWT_KEY" `
  -e Jwt__ExpirationMinutes="30" `
  -e Encryption__KeyBase64="PASTE_AES_KEY" `
  secure-transform-api
```

For production, prefer Docker/Kubernetes secret injection rather than typing secrets into command history.

## Important operational note

Encrypted data can only be decrypted with the same `Encryption:KeyBase64`. Because the API has no database, key backup, rotation, and recovery must be handled by your secret-management process. Losing the key permanently loses the ability to decrypt existing ciphertext.

## Development startup defaults

When the application runs with `ASPNETCORE_ENVIRONMENT=Development`, it now loads
`appsettings.Development.json`, so the sample project starts without passing an empty
value to `DecodeBase64`.

Development login:

```text
User ID: asad
Password: 123
```

The password `123` is intentionally weak and is included only to match the local Swagger test shown during development. These credentials and keys are for local development only. Do not use or copy them
into production. Production must provide `Credentials__UserId`,
`Credentials__PasswordHash`, `Jwt__SigningKeyBase64`, and
`Encryption__KeyBase64` through a protected secret store.

The decoder now reports the exact missing or malformed configuration key, such as
`Jwt:SigningKeyBase64` or `Encryption:KeyBase64`, instead of only reporting a generic
empty Base64 value.
