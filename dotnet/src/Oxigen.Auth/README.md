# Oxigen.Auth

Oxigen Auth for .NET 10 servers. No third-party dependencies.

```sh
dotnet add package Oxigen.Auth
```

```csharp
using Oxigen.Auth;

var oxigen = new OxigenClient(new OxigenOptions
{
    Issuer = "https://login.example.com",
    ClientId = builder.Configuration["Auth:ClientId"],
    ClientSecret = builder.Configuration["Auth:ClientSecret"],
    Audience = "https://api.example.com",
});
var claims = await oxigen.VerifyAccessTokenAsync(token, requiredScopes: ["orders:read"]);
```

Sign-in (authorization code with PKCE), access token validation (RS256 and ES256), refresh, revocation, client credentials and the users management API. Full guide: the Oxigen developer documentation, chapter "Server SDKs".

Licensed under Apache-2.0.
