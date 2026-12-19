<?php

declare(strict_types=1);

namespace Oxigen\Auth;

/**
 * Oxigen Auth for PHP servers (SDK-006). OpenSSL and streams only:
 * authorization code flow with PKCE, state, nonce and RFC 9207 checks; ID token and RFC 9068 access
 * token validation (RS256, ES256); refresh, revocation and client credentials; and the users
 * management API with an application API key.
 */
final class Oxigen
{
    public readonly string $issuer;
    public readonly Users $users;
    private ?array $metadata = null;
    /** @var array<string, \OpenSSLAsymmetricKey> */
    private array $keys = [];
    private int $keysLoadedAt = 0;

    public function __construct(
        string $issuer,
        private readonly ?string $clientId = null,
        private readonly ?string $clientSecret = null,
        private readonly ?string $apiKey = null,
        private readonly ?string $audience = null,
        private readonly int $clockTolerance = 5,
        private readonly float $timeout = 10.0,
    ) {
        $parts = parse_url($issuer);
        $host = $parts['host'] ?? '';
        $local = $host === 'localhost' || $host === '127.0.0.1' || str_ends_with($host, '.localhost');
        $scheme = $parts['scheme'] ?? '';
        if (!($scheme === 'https' || ($local && $scheme === 'http')) || isset($parts['query']) || isset($parts['fragment'])) {
            throw new OxigenException('configuration_error', 'issuer must be an https URL.');
        }
        if ($apiKey !== null && !preg_match('/^oxk_[0-9a-f]{24}_[A-Za-z0-9_-]{43}$/', $apiKey)) {
            throw new OxigenException('configuration_error', 'apiKey is not an Oxigen API key.');
        }
        if ($clockTolerance < 0 || $clockTolerance > 300) {
            throw new OxigenException('configuration_error', 'clockTolerance must be from 0 to 300 seconds.');
        }
        $this->issuer = rtrim($issuer, '/');
        $this->users = new Users($this);
    }

    // ------------------------------------------------------------------ HTTP

    /** @return array{0:int,1:array} */
    public function send(string $method, string $url, array $headers = [], ?string $body = null): array
    {
        $lines = ['Accept: application/json'];
        foreach ($headers as $name => $value) {
            $lines[] = "$name: $value";
        }
        $context = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $lines),
            'content' => $body ?? '',
            'ignore_errors' => true,
            'follow_location' => 0,
            'timeout' => $this->timeout,
        ]]);
        $raw = @file_get_contents($url, false, $context);
        if ($raw === false || !isset($http_response_header[0])) {
            throw new OxigenException('network_error', 'Oxigen could not be reached.');
        }
        preg_match('/^HTTP\/\S+\s+(\d{3})/', $http_response_header[0], $match);
        $decoded = $raw === '' ? [] : json_decode($raw, true);
        return [(int) ($match[1] ?? 0), is_array($decoded) ? $decoded : []];
    }

    public function metadata(): array
    {
        if ($this->metadata === null) {
            [$status, $document] = $this->send('GET', $this->issuer . '/.well-known/openid-configuration');
            if ($status !== 200 || empty($document['token_endpoint']) || empty($document['jwks_uri'])) {
                throw new OxigenException('discovery_failed', 'The issuer metadata could not be loaded.');
            }
            if (rtrim((string) ($document['issuer'] ?? ''), '/') !== $this->issuer) {
                throw new OxigenException('issuer_mismatch', 'The metadata names a different issuer.');
            }
            $this->metadata = $document;
        }
        return $this->metadata;
    }

    private function endpoint(string $name): string
    {
        $value = $this->metadata()[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new OxigenException('discovery_failed', "The issuer has no $name.");
        }
        return $value;
    }

    private static function b64(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        if ($decoded === false) {
            throw new OxigenException('invalid_token', 'The token is malformed.');
        }
        return $decoded;
    }

    private static function b64url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    /** DER helpers to turn a JWK into a PEM public key without extra libraries. */
    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }
        $bytes = ltrim(pack('N', $length), "\0");
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function der(int $tag, string $content): string
    {
        return chr($tag) . self::derLength(strlen($content)) . $content;
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\0");
        if ($bytes === '' || ord($bytes[0]) & 0x80) {
            $bytes = "\0" . $bytes;
        }
        return self::der(0x02, $bytes);
    }

    private static function pem(array $jwk): ?\OpenSSLAsymmetricKey
    {
        if (($jwk['kty'] ?? '') === 'RSA') {
            $algorithm = self::der(0x30, self::der(0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01") . "\x05\x00");
            $key = self::der(0x30, self::derInteger(self::b64($jwk['n'])) . self::derInteger(self::b64($jwk['e'])));
        } elseif (($jwk['kty'] ?? '') === 'EC' && ($jwk['crv'] ?? '') === 'P-256') {
            $algorithm = self::der(0x30, self::der(0x06, "\x2a\x86\x48\xce\x3d\x02\x01") . self::der(0x06, "\x2a\x86\x48\xce\x3d\x03\x01\x07"));
            $key = "\x04" . str_pad(self::b64($jwk['x']), 32, "\0", STR_PAD_LEFT) . str_pad(self::b64($jwk['y']), 32, "\0", STR_PAD_LEFT);
        } else {
            return null;
        }
        $spki = self::der(0x30, $algorithm . self::der(0x03, "\0" . $key));
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $resource = openssl_pkey_get_public($pem);
        return $resource === false ? null : $resource;
    }

    private function key(string $kid): \OpenSSLAsymmetricKey
    {
        $now = time();
        if ((!isset($this->keys[$kid]) && $now - $this->keysLoadedAt > 30) || $now - $this->keysLoadedAt > 600) {
            [$status, $document] = $this->send('GET', $this->endpoint('jwks_uri'));
            if ($status !== 200 || !isset($document['keys']) || !is_array($document['keys'])) {
                throw new OxigenException('discovery_failed', 'The issuer keys could not be loaded.');
            }
            $loaded = [];
            foreach ($document['keys'] as $jwk) {
                if (!is_array($jwk) || (isset($jwk['use']) && $jwk['use'] !== 'sig')) {
                    continue;
                }
                $key = self::pem($jwk);
                if ($key !== null) {
                    $loaded[(string) ($jwk['kid'] ?? '')] = $key;
                }
            }
            $this->keys = $loaded;
            $this->keysLoadedAt = $now;
        }
        return $this->keys[$kid] ?? throw new OxigenException('invalid_token', 'The token was signed with an unknown key.');
    }

    // ------------------------------------------------------------------ tokens

    private function verify(string $token, ?string $audience, ?string $type): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new OxigenException('invalid_token', 'The token is malformed.');
        }
        $header = json_decode(self::b64($parts[0]), true);
        $claims = json_decode(self::b64($parts[1]), true);
        $signature = self::b64($parts[2]);
        if (!is_array($header) || !is_array($claims)) {
            throw new OxigenException('invalid_token', 'The token is malformed.');
        }
        $alg = $header['alg'] ?? '';
        if ($alg !== 'RS256' && $alg !== 'ES256') {
            throw new OxigenException('invalid_token', 'Only RS256 and ES256 tokens are accepted.');
        }
        if ($type !== null) {
            $typ = strtolower((string) ($header['typ'] ?? ''));
            if ($typ !== $type && $typ !== "application/$type") {
                throw new OxigenException('invalid_token', 'The token has the wrong type.');
            }
        }
        $key = $this->key((string) ($header['kid'] ?? ''));
        if ($alg === 'ES256') {
            if (strlen($signature) !== 64) {
                throw new OxigenException('invalid_token', 'The token signature is not valid.');
            }
            $signature = self::der(0x30, self::derInteger(substr($signature, 0, 32)) . self::derInteger(substr($signature, 32)));
        }
        if (openssl_verify($parts[0] . '.' . $parts[1], $signature, $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw new OxigenException('invalid_token', 'The token signature is not valid.');
        }
        $now = time();
        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new OxigenException('invalid_token', 'The token was issued by another issuer.');
        }
        if (!is_numeric($claims['exp'] ?? null) || $claims['exp'] + $this->clockTolerance < $now) {
            throw new OxigenException('invalid_token', 'The token has expired.');
        }
        if (is_numeric($claims['nbf'] ?? null) && $claims['nbf'] - $this->clockTolerance > $now) {
            throw new OxigenException('invalid_token', 'The token is not valid yet.');
        }
        if ($audience !== null) {
            $aud = $claims['aud'] ?? null;
            if (!(is_array($aud) ? in_array($audience, $aud, true) : $aud === $audience)) {
                throw new OxigenException('invalid_token', 'The token is for another audience.');
            }
        }
        return $claims;
    }

    /** Validate an RFC 9068 access token for your API. */
    public function verifyAccessToken(string $token, ?string $audience = null, array $requiredScopes = []): array
    {
        $target = $audience ?? $this->audience ?? throw new OxigenException('configuration_error', 'audience is required to validate access tokens.');
        $claims = $this->verify($token, $target, 'at+jwt');
        $granted = preg_split('/\s+/', (string) ($claims['scope'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
        $missing = array_values(array_diff($requiredScopes, $granted));
        if ($missing) {
            throw new OxigenException('insufficient_scope', 'Missing scope: ' . implode(' ', $missing) . '.');
        }
        return $claims;
    }

    private function clientHeaders(array &$parameters): array
    {
        if ($this->clientId === null) {
            throw new OxigenException('configuration_error', 'clientId is required for this call.');
        }
        $headers = ['Content-Type' => 'application/x-www-form-urlencoded'];
        if ($this->clientSecret !== null) {
            $headers['Authorization'] = 'Basic ' . base64_encode(rawurlencode($this->clientId) . ':' . rawurlencode($this->clientSecret));
        } else {
            $parameters['client_id'] = $this->clientId;
        }
        return $headers;
    }

    private function token(array $parameters): array
    {
        $headers = $this->clientHeaders($parameters);
        [$status, $body] = $this->send('POST', $this->endpoint('token_endpoint'), $headers, http_build_query($parameters, '', '&', PHP_QUERY_RFC3986));
        if ($status !== 200 || empty($body['access_token'])) {
            $error = is_string($body['error'] ?? null) ? $body['error'] : null;
            throw new OxigenException('token_error', (string) ($body['error_description'] ?? $error ?? 'The token request failed.'), $status, $error);
        }
        return $body;
    }

    /** @return array{0:string,1:array} the URL and the transaction to keep until the callback */
    public function authorizationUrl(string $redirectUri, array $scopes = ['openid', 'profile', 'email']): array
    {
        if ($this->clientId === null) {
            throw new OxigenException('configuration_error', 'clientId is required for this call.');
        }
        $transaction = [
            'state' => self::b64url(random_bytes(32)),
            'nonce' => self::b64url(random_bytes(32)),
            'code_verifier' => self::b64url(random_bytes(32)),
            'redirect_uri' => $redirectUri,
            'created_at' => time(),
        ];
        $query = http_build_query([
            'client_id' => $this->clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
            'scope' => implode(' ', $scopes),
            'state' => $transaction['state'],
            'nonce' => $transaction['nonce'],
            'code_challenge' => self::b64url(hash('sha256', $transaction['code_verifier'], true)),
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);
        return [$this->endpoint('authorization_endpoint') . '?' . $query, $transaction];
    }

    /** Exchange the code from the callback URL; the result holds the tokens and the verified ID token "claims". */
    public function handleCallback(string $callbackUrl, array $transaction): array
    {
        if (time() - (int) $transaction['created_at'] > 600) {
            throw new OxigenException('invalid_state', 'The sign-in took too long; start again.');
        }
        parse_str((string) parse_url($callbackUrl, PHP_URL_QUERY), $params);
        if (!is_string($params['state'] ?? null) || !hash_equals($transaction['state'], $params['state'])) {
            throw new OxigenException('invalid_state', 'The sign-in response does not belong to this session.');
        }
        if (isset($params['iss']) && rtrim((string) $params['iss'], '/') !== $this->issuer) {
            throw new OxigenException('issuer_mismatch', 'The response came from another issuer (RFC 9207).');
        }
        if (isset($params['error'])) {
            throw new OxigenException('authorization_error', (string) ($params['error_description'] ?? $params['error']), null, (string) $params['error']);
        }
        if (empty($params['code'])) {
            throw new OxigenException('authorization_error', 'The response has no authorization code.');
        }
        $tokens = $this->token(['grant_type' => 'authorization_code', 'code' => $params['code'], 'redirect_uri' => $transaction['redirect_uri'], 'code_verifier' => $transaction['code_verifier']]);
        if (empty($tokens['id_token'])) {
            throw new OxigenException('invalid_id_token', 'No ID token was returned.');
        }
        $claims = $this->verify($tokens['id_token'], $this->clientId, null);
        if (!is_string($claims['nonce'] ?? null) || !hash_equals($transaction['nonce'], $claims['nonce'])) {
            throw new OxigenException('invalid_id_token', 'The ID token nonce does not match.');
        }
        $tokens['claims'] = $claims;
        return $tokens;
    }

    public function refresh(string $refreshToken): array
    {
        return $this->token(['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken]);
    }

    /** Machine-to-machine token for a registered API (its identifier is the resource). */
    public function clientCredentials(string $resource, array $scopes = []): array
    {
        $parameters = ['grant_type' => 'client_credentials', 'resource' => $resource];
        if ($scopes) {
            $parameters['scope'] = implode(' ', $scopes);
        }
        return $this->token($parameters);
    }

    public function revoke(string $token, ?string $hint = null): void
    {
        $parameters = ['token' => $token] + ($hint ? ['token_type_hint' => $hint] : []);
        $headers = $this->clientHeaders($parameters);
        [$status, $body] = $this->send('POST', $this->endpoint('revocation_endpoint'), $headers, http_build_query($parameters, '', '&', PHP_QUERY_RFC3986));
        if ($status !== 200) {
            throw new OxigenException('token_error', 'Revocation failed.', $status, is_string($body['error'] ?? null) ? $body['error'] : null);
        }
    }

    // ------------------------------------------------------------------ management API

    public function call(string $method, string $path, ?array $body = null): array
    {
        if ($this->apiKey === null) {
            throw new OxigenException('configuration_error', 'apiKey is required for the management API.');
        }
        $headers = ['Authorization' => 'Bearer ' . $this->apiKey] + ($body !== null ? ['Content-Type' => 'application/json'] : []);
        [$status, $result] = $this->send($method, $this->issuer . '/api/v1' . $path, $headers, $body !== null ? json_encode($body, JSON_THROW_ON_ERROR) : null);
        if ($status >= 400) {
            $error = is_string($result['error'] ?? null) ? $result['error'] : 'api_error';
            throw new OxigenException('api_error', (string) ($result['error_description'] ?? $error), $status, $error);
        }
        return $result;
    }
}
