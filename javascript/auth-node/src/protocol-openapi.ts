/**
 * SDK-001: public contract for the OAuth 2.0 / OpenID Connect endpoints every Oxigen Auth workspace
 * issuer serves (oidc-provider default routes). Request and response shapes follow the RFCs; the
 * discovery document remains authoritative for a given workspace's enabled features.
 */
export const protocolOperations = [
  {
    id: 'discovery',
    method: 'GET',
    path: '/.well-known/openid-configuration',
    summary: 'OpenID Provider metadata',
    tag: 'Discovery',
    description:
      'OpenID Connect Discovery 1.0 / RFC 8414 metadata: endpoints, supported grants, scopes, claims and algorithms for this workspace.',
    auth: 'none',
  },
  {
    id: 'jwks',
    method: 'GET',
    path: '/jwks',
    summary: 'Signing keys',
    tag: 'Discovery',
    description:
      'JSON Web Key Set used to verify ID tokens and JWT access tokens. Cache it and refresh when a token names an unknown kid.',
    auth: 'none',
  },
  {
    id: 'authorize',
    method: 'GET',
    path: '/auth',
    summary: 'Authorization request',
    tag: 'Authorization',
    description:
      'Starts browser sign-in (authorization code flow with PKCE S256, required). Optional organization selects an organization context; acr_values requests a sign-in assurance.',
    auth: 'none',
  },
  {
    id: 'pushedAuthorization',
    method: 'POST',
    path: '/request',
    summary: 'Pushed authorization request',
    tag: 'Authorization',
    description:
      'RFC 9126: send authorization parameters directly and receive a request_uri for /auth.',
    auth: 'client',
    body: 'PushedAuthorizationRequest',
  },
  {
    id: 'token',
    method: 'POST',
    path: '/token',
    summary: 'Token request',
    tag: 'Tokens',
    description:
      'Exchange an authorization code, refresh token, device code or CIBA request, or obtain a client credentials token. Refresh tokens rotate on use.',
    auth: 'client',
    body: 'TokenRequest',
  },
  {
    id: 'userinfo',
    method: 'GET',
    path: '/me',
    summary: 'UserInfo',
    tag: 'Tokens',
    description:
      'OpenID Connect UserInfo for a user access token: subject and the claims released for its scopes.',
    auth: 'bearer',
  },
  {
    id: 'introspect',
    method: 'POST',
    path: '/token/introspection',
    summary: 'Token introspection',
    tag: 'Tokens',
    description:
      'RFC 7662: whether a token is active, with its subject, client, scope, expiry and organization context.',
    auth: 'client',
    body: 'TokenOnlyRequest',
  },
  {
    id: 'revoke',
    method: 'POST',
    path: '/token/revocation',
    summary: 'Token revocation',
    tag: 'Tokens',
    description:
      'RFC 7009: revoke an access or refresh token. Always succeeds for unknown tokens.',
    auth: 'client',
    body: 'TokenOnlyRequest',
  },
  {
    id: 'deviceAuthorization',
    method: 'POST',
    path: '/device/auth',
    summary: 'Device authorization',
    tag: 'Authorization',
    description:
      'RFC 8628: obtain a device_code and user_code for input-constrained devices, then poll /token.',
    auth: 'client',
    body: 'DeviceAuthorizationRequest',
  },
  {
    id: 'backchannelAuthentication',
    method: 'POST',
    path: '/backchannel',
    summary: 'Client-initiated backchannel authentication',
    tag: 'Authorization',
    description:
      'OpenID CIBA (poll mode) for registered agents and services that need a person’s out-of-band approval.',
    auth: 'client',
    body: 'BackchannelRequest',
  },
  {
    id: 'endSession',
    method: 'GET',
    path: '/session/end',
    summary: 'RP-initiated logout',
    tag: 'Sessions',
    description:
      'OpenID Connect RP-Initiated Logout 1.0 with id_token_hint and a registered post_logout_redirect_uri.',
    auth: 'none',
  },
] as const;
export type ProtocolOperation = (typeof protocolOperations)[number];

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const form = (schema: unknown) => ({ 'application/x-www-form-urlencoded': { schema } });
const json = (schema: unknown) => ({ 'application/json': { schema } });
const oauthError = (description: string) => ({
  description,
  content: json(ref('OAuthError')),
});

/** Use the customer's issuer URL; the default is a replaceable documentation example. */
export function createProtocolOpenApi(issuer = 'https://login.example.com') {
  const url = new URL(issuer);
  if (
    (url.protocol !== 'https:' &&
      !(
        url.protocol === 'http:' &&
        ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
      )) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  )
    throw new TypeError('Use an HTTPS workspace issuer (HTTP loopback is allowed).');
  const paths: Record<string, Record<string, unknown>> = {};
  for (const operation of protocolOperations) {
    const parameters: Record<string, unknown>[] = [];
    if (operation.id === 'authorize')
      for (const [name, required, description] of [
        ['client_id', true, 'Your application’s client ID.'],
        ['redirect_uri', true, 'A redirect URI registered for the application.'],
        ['response_type', true, 'Always code.'],
        ['scope', true, 'Space-separated, including openid for sign-in.'],
        ['state', true, 'Opaque value you verify on return (CSRF protection).'],
        ['code_challenge', true, 'Base64url SHA-256 of your code_verifier.'],
        ['code_challenge_method', true, 'Always S256.'],
        ['nonce', false, 'Echoed in the ID token; verify it.'],
        ['prompt', false, 'login, consent, select_account or none.'],
        ['max_age', false, 'Maximum authentication age in seconds.'],
        [
          'acr_values',
          false,
          'Requested assurance, for example urn:oxigen:acr:webauthn-uv.',
        ],
        ['login_hint', false, 'Email address to prefill.'],
        ['ui_locales', false, 'Preferred languages: en, fr, de, es, tr.'],
        ['organization', false, 'Organization slug or ID for organization sign-in.'],
        [
          'resource',
          false,
          'RFC 8707 API identifier for an audience-restricted access token.',
        ],
        ['request_uri', false, 'From a pushed authorization request.'],
      ] as const)
        parameters.push({
          name,
          in: 'query',
          required,
          description,
          schema: { type: 'string' },
        });
    if (operation.id === 'endSession')
      for (const [name, description] of [
        ['id_token_hint', 'A previously issued ID token.'],
        ['post_logout_redirect_uri', 'A registered post-logout redirect URI.'],
        ['state', 'Returned to the post-logout redirect.'],
        ['client_id', 'Your client ID when no id_token_hint is sent.'],
      ] as const)
        parameters.push({ name, in: 'query', description, schema: { type: 'string' } });
    const success: Record<string, unknown> =
      operation.id === 'discovery'
        ? { description: 'Provider metadata.', content: json(ref('ProviderMetadata')) }
        : operation.id === 'jwks'
          ? { description: 'Public signing keys.', content: json(ref('JsonWebKeySet')) }
          : operation.id === 'authorize' || operation.id === 'endSession'
            ? { description: 'HTML sign-in or logout experience, or a redirect.' }
            : operation.id === 'token'
              ? { description: 'Tokens issued.', content: json(ref('TokenResponse')) }
              : operation.id === 'userinfo'
                ? { description: 'Released claims.', content: json(ref('UserInfo')) }
                : operation.id === 'introspect'
                  ? {
                      description: 'Token state (active false for unknown tokens).',
                      content: json(ref('IntrospectionResponse')),
                    }
                  : operation.id === 'revoke'
                    ? { description: 'Revoked or already invalid.' }
                    : operation.id === 'deviceAuthorization'
                      ? {
                          description: 'Device and user codes.',
                          content: json(ref('DeviceAuthorizationResponse')),
                        }
                      : operation.id === 'pushedAuthorization'
                        ? {
                            description: 'Request URI for /auth.',
                            content: json(ref('PushedAuthorizationResponse')),
                          }
                        : {
                            description: 'Backchannel request accepted.',
                            content: json(ref('BackchannelResponse')),
                          };
    (paths[operation.path] ??= {})[operation.method.toLowerCase()] = {
      operationId: operation.id,
      summary: operation.summary,
      description: operation.description,
      tags: [operation.tag],
      security:
        operation.auth === 'client'
          ? [{ clientSecretBasic: [] }, { clientSecretPost: [] }, { privateKeyJwt: [] }]
          : operation.auth === 'bearer'
            ? [{ accessToken: [] }]
            : [],
      parameters,
      ...('body' in operation
        ? { requestBody: { required: true, content: form(ref(operation.body)) } }
        : {}),
      responses: {
        [operation.id === 'pushedAuthorization' ? '201' : '200']: success,
        ...(operation.auth === 'none'
          ? {}
          : {
              '400': oauthError(
                'invalid_request, invalid_grant or unsupported_grant_type.',
              ),
              '401': oauthError('invalid_client or invalid_token.'),
            }),
        '429': { description: 'Too many requests; retry after the indicated interval.' },
      },
    };
  }
  const tokenTypes = { type: 'string', enum: ['access_token', 'refresh_token'] };
  return {
    openapi: '3.1.0',
    info: {
      title: 'Oxigen Auth OAuth 2.0 and OpenID Connect endpoints',
      version: '1.0.0',
      description:
        'Protocol endpoints of an Oxigen Auth workspace issuer. Use a certified OAuth/OIDC client library where possible; PKCE S256 is required for every authorization code flow. The discovery document is authoritative for the features enabled on your workspace.',
    },
    servers: [{ url: url.href.replace(/\/$/, '') }],
    tags: [
      { name: 'Discovery', description: 'Metadata and signing keys.' },
      { name: 'Authorization', description: 'Starting sign-in and approvals.' },
      { name: 'Tokens', description: 'Issuing, using, inspecting and revoking tokens.' },
      { name: 'Sessions', description: 'Ending sessions.' },
    ],
    paths,
    components: {
      securitySchemes: {
        clientSecretBasic: {
          type: 'http',
          scheme: 'basic',
          description: 'client_secret_basic.',
        },
        clientSecretPost: {
          type: 'apiKey',
          in: 'header',
          name: 'client_secret',
          description:
            'client_secret_post: client_id and client_secret in the form body.',
        },
        privateKeyJwt: {
          type: 'apiKey',
          in: 'header',
          name: 'client_assertion',
          description:
            'private_key_jwt (RFC 7523): client_assertion_type and client_assertion in the form body. Mutual TLS methods (RFC 8705) use the mtls_endpoint_aliases from discovery.',
        },
        accessToken: {
          type: 'http',
          scheme: 'bearer',
          description: 'A user access token.',
        },
      },
      schemas: {
        TokenRequest: {
          type: 'object',
          required: ['grant_type'],
          properties: {
            grant_type: {
              type: 'string',
              enum: [
                'authorization_code',
                'refresh_token',
                'client_credentials',
                'urn:ietf:params:oauth:grant-type:device_code',
                'urn:openid:params:grant-type:ciba',
                'urn:ietf:params:oauth:grant-type:token-exchange',
              ],
            },
            code: { type: 'string' },
            redirect_uri: { type: 'string', format: 'uri' },
            code_verifier: { type: 'string', minLength: 43, maxLength: 128 },
            refresh_token: { type: 'string' },
            device_code: { type: 'string' },
            auth_req_id: { type: 'string' },
            scope: { type: 'string' },
            resource: { type: 'string', format: 'uri' },
            subject_token: { type: 'string' },
            subject_token_type: { type: 'string' },
            actor_token: { type: 'string' },
            actor_token_type: { type: 'string' },
          },
        },
        TokenOnlyRequest: {
          type: 'object',
          required: ['token'],
          properties: { token: { type: 'string' }, token_type_hint: tokenTypes },
        },
        PushedAuthorizationRequest: {
          type: 'object',
          required: ['response_type', 'redirect_uri', 'scope', 'code_challenge'],
          properties: {
            response_type: { const: 'code' },
            redirect_uri: { type: 'string', format: 'uri' },
            scope: { type: 'string' },
            state: { type: 'string' },
            nonce: { type: 'string' },
            code_challenge: { type: 'string' },
            code_challenge_method: { const: 'S256' },
            organization: { type: 'string' },
          },
        },
        DeviceAuthorizationRequest: {
          type: 'object',
          properties: { scope: { type: 'string' } },
        },
        BackchannelRequest: {
          type: 'object',
          required: ['scope', 'login_hint'],
          properties: {
            scope: { type: 'string' },
            login_hint: { type: 'string' },
            binding_message: { type: 'string', maxLength: 128 },
          },
        },
        TokenResponse: {
          type: 'object',
          required: ['access_token', 'token_type', 'expires_in'],
          properties: {
            access_token: { type: 'string' },
            token_type: { type: 'string', enum: ['Bearer', 'DPoP'] },
            expires_in: { type: 'integer' },
            id_token: { type: 'string' },
            refresh_token: { type: 'string' },
            scope: { type: 'string' },
            issued_token_type: { type: 'string' },
          },
        },
        UserInfo: {
          type: 'object',
          required: ['sub'],
          properties: {
            sub: { type: 'string' },
            email: { type: 'string', format: 'email' },
            email_verified: { type: 'boolean' },
            preferred_username: { type: 'string' },
            org_id: { type: 'string', format: 'uuid' },
            org_slug: { type: 'string' },
            org_name: { type: 'string' },
            org_role: { type: 'string', enum: ['owner', 'admin', 'member', 'viewer'] },
            org_metadata: { type: 'object', additionalProperties: { type: 'string' } },
          },
          additionalProperties: true,
        },
        IntrospectionResponse: {
          type: 'object',
          required: ['active'],
          properties: {
            active: { type: 'boolean' },
            sub: { type: 'string' },
            client_id: { type: 'string' },
            scope: { type: 'string' },
            exp: { type: 'integer' },
            iat: { type: 'integer' },
            token_type: { type: 'string' },
            aud: {
              oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
            },
            cnf: { type: 'object' },
          },
          additionalProperties: true,
        },
        DeviceAuthorizationResponse: {
          type: 'object',
          required: ['device_code', 'user_code', 'verification_uri', 'expires_in'],
          properties: {
            device_code: { type: 'string' },
            user_code: { type: 'string' },
            verification_uri: { type: 'string', format: 'uri' },
            verification_uri_complete: { type: 'string', format: 'uri' },
            expires_in: { type: 'integer' },
            interval: { type: 'integer' },
          },
        },
        PushedAuthorizationResponse: {
          type: 'object',
          required: ['request_uri', 'expires_in'],
          properties: {
            request_uri: { type: 'string' },
            expires_in: { type: 'integer' },
          },
        },
        BackchannelResponse: {
          type: 'object',
          required: ['auth_req_id', 'expires_in'],
          properties: {
            auth_req_id: { type: 'string' },
            expires_in: { type: 'integer' },
            interval: { type: 'integer' },
          },
        },
        ProviderMetadata: {
          type: 'object',
          required: ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'],
          properties: {
            issuer: { type: 'string', format: 'uri' },
            authorization_endpoint: { type: 'string', format: 'uri' },
            token_endpoint: { type: 'string', format: 'uri' },
            jwks_uri: { type: 'string', format: 'uri' },
            userinfo_endpoint: { type: 'string', format: 'uri' },
            introspection_endpoint: { type: 'string', format: 'uri' },
            revocation_endpoint: { type: 'string', format: 'uri' },
            end_session_endpoint: { type: 'string', format: 'uri' },
            mtls_endpoint_aliases: { type: 'object' },
          },
          additionalProperties: true,
        },
        JsonWebKeySet: {
          type: 'object',
          required: ['keys'],
          properties: { keys: { type: 'array', items: { type: 'object' } } },
        },
        OAuthError: {
          type: 'object',
          required: ['error'],
          properties: {
            error: { type: 'string' },
            error_description: { type: 'string' },
          },
        },
      },
    },
  };
}

const quote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`;
const tokenScope = /^[\x21\x23-\x5b\x5d-\x7e]+( [\x21\x23-\x5b\x5d-\x7e]+)*$/;

/**
 * Terminal commands for server-side protocol calls. Secrets and tokens are read from environment
 * variables in the developer's shell (AUTH_CLIENT_ID, AUTH_CLIENT_SECRET, AUTH_TOKEN), never typed
 * into or rendered by the web page.
 */
export function protocolCurl(input: {
  operationId:
    | 'discovery'
    | 'jwks'
    | 'token'
    | 'userinfo'
    | 'introspect'
    | 'revoke'
    | 'deviceAuthorization';
  issuer: string;
  grantType?: 'client_credentials' | 'refresh_token';
  scope?: string;
  resource?: string;
  tokenTypeHint?: 'access_token' | 'refresh_token';
}) {
  const operation = protocolOperations.find((value) => value.id === input.operationId);
  if (!operation) throw new TypeError('Choose a supported operation.');
  const base = createProtocolOpenApi(input.issuer).servers[0]!.url;
  const url = base + operation.path;
  const lines = [
    `curl --silent --show-error --fail-with-body --globoff --proto ${quote(url.startsWith('https:') ? '=https' : '=http')}`,
    `  --request ${operation.method}`,
    `  --url ${quote(url)}`,
    "  --header 'Accept: application/json'",
  ];
  if (operation.auth === 'bearer')
    lines.push(
      '  --header "Authorization: Bearer ${AUTH_TOKEN:?Set AUTH_TOKEN to an access token}"',
    );
  if (operation.auth === 'client')
    lines.push(
      '  --user "${AUTH_CLIENT_ID:?Set AUTH_CLIENT_ID}:${AUTH_CLIENT_SECRET:?Set AUTH_CLIENT_SECRET in your shell}"',
    );
  if (input.scope !== undefined && input.scope !== '' && !tokenScope.test(input.scope))
    throw new TypeError(
      'Scopes are space-separated names without quotes or backslashes.',
    );
  if (input.resource) {
    let resource: URL;
    try {
      resource = new URL(input.resource);
    } catch {
      throw new TypeError('The API identifier must be an absolute URI.');
    }
    if (resource.hash)
      throw new TypeError('The API identifier cannot contain a fragment.');
  }
  const field = (name: string, value: string) =>
    `  --data-urlencode ${quote(`${name}=${value}`)}`;
  if (operation.id === 'token') {
    if (input.grantType !== 'client_credentials' && input.grantType !== 'refresh_token')
      throw new TypeError('Choose client credentials or refresh token.');
    lines.push(field('grant_type', input.grantType));
    if (input.grantType === 'refresh_token')
      lines.push(
        '  --data-urlencode "refresh_token=${AUTH_TOKEN:?Set AUTH_TOKEN to a refresh token}"',
      );
    if (input.scope) lines.push(field('scope', input.scope));
    if (input.resource) lines.push(field('resource', input.resource));
  } else if (operation.id === 'introspect' || operation.id === 'revoke') {
    lines.push('  --data-urlencode "token=${AUTH_TOKEN:?Set AUTH_TOKEN to the token}"');
    if (input.tokenTypeHint) {
      if (!['access_token', 'refresh_token'].includes(input.tokenTypeHint))
        throw new TypeError('Choose a supported token type hint.');
      lines.push(field('token_type_hint', input.tokenTypeHint));
    }
  } else if (operation.id === 'deviceAuthorization' && input.scope)
    lines.push(field('scope', input.scope));
  return lines.join(' \\\n');
}
