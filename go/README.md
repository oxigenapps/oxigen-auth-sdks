# Oxigen Auth for Go

Standard library only. Go 1.22 or later.

```sh
go get go.oxigen.ca/auth/oxigen
```

```go
import "go.oxigen.ca/auth/oxigen"

client, err := oxigen.New(oxigen.Options{
	Issuer:       "https://login.example.com",
	ClientID:     os.Getenv("AUTH_CLIENT_ID"),
	ClientSecret: os.Getenv("AUTH_CLIENT_SECRET"),
	Audience:     "https://api.example.com",
})
claims, err := client.VerifyAccessToken(ctx, token, "", "orders:read")
```

Sign-in (authorization code with PKCE), access token validation (RS256 and ES256), refresh, revocation, client credentials and the users management API. Full guide: the Oxigen developer documentation, chapter "Server SDKs".

Licensed under Apache-2.0.
