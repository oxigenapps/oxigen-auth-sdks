# oxigen/oxigen-auth

Oxigen Auth for PHP 8.1+ servers. Requires only the openssl and json extensions.

```sh
composer require oxigen/oxigen-auth
```

```php
use Oxigen\Auth\Oxigen;

$oxigen = new Oxigen(
    'https://login.example.com',
    clientId: getenv('AUTH_CLIENT_ID'),
    clientSecret: getenv('AUTH_CLIENT_SECRET'),
    audience: 'https://api.example.com',
);
$claims = $oxigen->verifyAccessToken($token, null, ['orders:read']);
```

Sign-in (authorization code with PKCE), access token validation (RS256 and ES256), refresh, revocation, client credentials and the users management API. Full guide: the Oxigen developer documentation, chapter "Server SDKs".

Licensed under Apache-2.0.
