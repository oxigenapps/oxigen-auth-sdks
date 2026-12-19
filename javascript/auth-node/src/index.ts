import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createRemoteJWKSet, customFetch, jwtVerify, type JWTPayload } from 'jose';

/**
 * Oxigen Auth for Node.js servers (SDK-004).
 *
 * - Sign-in for server-side (confidential) web applications: authorization code flow with PKCE,
 *   state, nonce and RFC 9207 issuer checks; ID tokens verified against the issuer's keys.
 * - Session refresh with rotating refresh tokens; token revocation; RP-initiated logout.
 * - JWT access token validation for your APIs (RFC 9068), plus Express/Connect middleware.
 * - Client credentials tokens for machine-to-machine calls.
 * - The management API (create, look up, update, suspend, reactivate and delete users) using an
 *   application API key created in the Oxigen Tenant portal.
 */

export type OxigenOptions = {
  /** Your workspace issuer, e.g. https://login.example.com */
  issuer: string;
  /** Application client ID (needed for sign-in, refresh, revocation and client credentials). */
  clientId?: string;
  /** Client secret of a web or service application. Keep it on the server. */
  clientSecret?: string;
  /** Management API key (`oxk_…`) created for the application in the Tenant portal. */
  apiKey?: string;
  /** Default audience (registered API identifier) for access token validation. */
  audience?: string;
  /** Allowed clock skew in seconds when validating tokens (default 5). */
  clockTolerance?: number;
  /** Timeout for each HTTP request to Oxigen in milliseconds (default 10 000). */
  timeoutMs?: number;
  /** Shared across workers in a multi-process application. consume must be atomic. */
  transactionStore?: LoginTransactionStore;
  /** Capacity of the default process-local login store (default 10,000). */
  maxPendingTransactions?: number;
  fetch?: typeof fetch;
};

export type OxigenErrorCode =
  | 'configuration_error'
  | 'discovery_failed'
  | 'invalid_state'
  | 'issuer_mismatch'
  | 'authorization_error'
  | 'token_error'
  | 'invalid_id_token'
  | 'invalid_token'
  | 'insufficient_scope'
  | 'login_required'
  | 'transaction_store_error'
  | 'api_error'
  | 'network_error';

export class OxigenError extends Error {
  constructor(
    readonly code: OxigenErrorCode,
    message: string,
    /** HTTP status of an API response, when there was one. */
    readonly status?: number,
    /** Machine-readable error returned by Oxigen (e.g. `user_exists`, `invalid_grant`). */
    readonly error?: string,
  ) {
    super(message);
    this.name = 'OxigenError';
  }
}

export type AccessTokenClaims = JWTPayload & {
  scope?: string;
  client_id?: string;
  /** Scopes as a list (parsed from `scope`). */
  scopes: string[];
};
export type IdTokenClaims = JWTPayload & {
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  nonce?: string;
};

export type Session = {
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  /** Epoch seconds when the access token expires. */
  expiresAt: number;
  scope: string;
  tokenType: string;
  /** Verified ID token claims (when an ID token was issued). */
  user?: IdTokenClaims;
};

/** Sign-in transaction to keep server-side (e.g. in an encrypted, HttpOnly cookie) until callback. */
export type LoginTransaction = {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  createdAt: number;
};

export type LoginTransactionStore = {
  save(key: string, transaction: LoginTransaction): Promise<void>;
  /** Return and delete in one operation; a concurrent/replayed consume returns undefined. */
  consume(key: string): Promise<LoginTransaction | undefined>;
};

export type ManagedUser = {
  id: string;
  email: string;
  email_verified: boolean;
  status: 'active' | 'pending' | 'suspended' | 'deprovisioned';
  given_name: string;
  family_name: string;
  name: string;
  directory_managed: boolean;
  created_at: string;
};

type Discovery = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  end_session_endpoint?: string;
  revocation_endpoint?: string;
  introspection_endpoint?: string;
};

const random = () => randomBytes(32).toString('base64url');
const challengeOf = (verifier: string) =>
  createHash('sha256').update(verifier).digest('base64url');
const sameText = (a: string, b: string) => {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
};
const algorithms = ['RS256', 'PS256', 'ES256'];
const transactionLifetime = 600;

function memoryTransactions(capacity: number): LoginTransactionStore {
  const entries = new Map<string, LoginTransaction>();
  function prune() {
    const now = Math.floor(Date.now() / 1000);
    for (const [key, transaction] of entries)
      if (now - transaction.createdAt > transactionLifetime) entries.delete(key);
  }
  return {
    async save(key, transaction) {
      prune();
      if (entries.size >= capacity || entries.has(key))
        throw new OxigenError(
          'transaction_store_error',
          'The sign-in request could not be saved.',
        );
      entries.set(key, { ...transaction });
    },
    async consume(key) {
      prune();
      const transaction = entries.get(key);
      entries.delete(key);
      return transaction;
    },
  };
}

function normalizeIssuer(value: string) {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new OxigenError('configuration_error', 'issuer must be an absolute URL.');
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(local && url.protocol === 'http:'))
    throw new OxigenError('configuration_error', 'issuer must use HTTPS.');
  if (url.search || url.hash)
    throw new OxigenError(
      'configuration_error',
      'issuer must not have a query or fragment.',
    );
  return url.href.replace(/\/$/, '');
}

export class Oxigen {
  readonly issuer: string;
  private readonly options: OxigenOptions;
  private readonly http: typeof fetch;
  private readonly transactions: LoginTransactionStore;
  private discovery?: Promise<Discovery>;
  private jwks?: ReturnType<typeof createRemoteJWKSet>;
  /** User management API (requires `apiKey`). */
  readonly users: UsersApi;
  readonly groups: GroupsApi;
  readonly roles: RolesApi;

  constructor(options: OxigenOptions) {
    this.issuer = normalizeIssuer(options.issuer);
    if (
      options.apiKey !== undefined &&
      !/^oxk_[0-9a-f]{24}_[A-Za-z0-9_-]{43}$/.test(options.apiKey)
    )
      throw new OxigenError('configuration_error', 'apiKey is not an Oxigen API key.');
    this.options = { ...options };
    this.http = options.fetch ?? fetch;
    if (
      options.clockTolerance !== undefined &&
      (!Number.isFinite(options.clockTolerance) ||
        options.clockTolerance < 0 ||
        options.clockTolerance > 300)
    )
      throw new OxigenError(
        'configuration_error',
        'clockTolerance must be from 0 to 300 seconds.',
      );
    const capacity = options.maxPendingTransactions ?? 10_000;
    if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > 1_000_000)
      throw new OxigenError(
        'configuration_error',
        'maxPendingTransactions must be from 1 to 1000000.',
      );
    this.transactions = options.transactionStore ?? memoryTransactions(capacity);
    this.users = new UsersApi(this, options.apiKey);
    this.groups = new GroupsApi(this, options.apiKey);
    this.roles = new RolesApi(this, options.apiKey);
  }

  private transactionKey(state: string) {
    return createHash('sha256')
      .update(
        JSON.stringify([
          'oxigen.sdk.login.v1',
          this.issuer,
          this.client().clientId,
          state,
        ]),
      )
      .digest('hex');
  }

  /** @internal */
  async request(url: string, init: RequestInit) {
    try {
      return await this.http(url, {
        ...init,
        redirect: 'error',
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 10_000),
      });
    } catch {
      throw new OxigenError('network_error', 'Oxigen could not be reached.');
    }
  }

  private metadata() {
    this.discovery ??= (async () => {
      const response = await this.request(
        `${this.issuer}/.well-known/openid-configuration`,
        {
          headers: { accept: 'application/json' },
        },
      );
      const document = (await response.json().catch(() => undefined)) as
        Discovery | undefined;
      if (!response.ok || !document?.token_endpoint || !document.jwks_uri)
        throw new OxigenError(
          'discovery_failed',
          'The issuer metadata could not be loaded.',
        );
      if (normalizeIssuer(document.issuer) !== this.issuer)
        throw new OxigenError(
          'issuer_mismatch',
          'The metadata names a different issuer.',
        );
      return document;
    })().catch((error) => {
      this.discovery = undefined;
      throw error;
    });
    return this.discovery;
  }

  private async keys() {
    if (!this.jwks) {
      const { jwks_uri } = await this.metadata();
      this.jwks = createRemoteJWKSet(new URL(jwks_uri), {
        [customFetch]: (url: string, init: RequestInit) => this.http(url, init),
        cooldownDuration: 30_000,
        cacheMaxAge: 600_000,
      });
    }
    return this.jwks;
  }

  private client() {
    const { clientId, clientSecret } = this.options;
    if (!clientId)
      throw new OxigenError('configuration_error', 'clientId is required for this call.');
    return { clientId, clientSecret };
  }

  /** client_secret_basic when a secret is configured (RFC 6749 §2.3.1), otherwise a public client. */
  private async tokenRequest(parameters: Record<string, string>) {
    const { clientId, clientSecret } = this.client();
    const { token_endpoint } = await this.metadata();
    const body = new URLSearchParams(parameters);
    const headers: Record<string, string> = {
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
    };
    if (clientSecret)
      headers.authorization = `Basic ${Buffer.from(
        `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
      ).toString('base64')}`;
    else body.set('client_id', clientId);
    const response = await this.request(token_endpoint, {
      method: 'POST',
      headers,
      body,
    });
    const result = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok) {
      const error = typeof result.error === 'string' ? result.error : 'token_error';
      throw new OxigenError(
        error === 'invalid_grant' ? 'login_required' : 'token_error',
        `The token request was refused (${error}).`,
        response.status,
        error,
      );
    }
    if (typeof result.access_token !== 'string')
      throw new OxigenError('token_error', 'The token response has no access token.');
    return result;
  }

  // ---------------------------------------------------------------- token validation

  /**
   * Validate an RFC 9068 JWT access token issued by this workspace: signature (issuer JWKS), issuer,
   * audience, expiry and token type. Optionally require scopes. Sender-constrained (DPoP) tokens
   * are refused because this helper does not verify DPoP proofs.
   */
  async verifyAccessToken(
    token: string,
    options: { audience?: string | string[]; scopes?: string[] } = {},
  ): Promise<AccessTokenClaims> {
    const audience = options.audience ?? this.options.audience;
    if (!audience)
      throw new OxigenError(
        'configuration_error',
        'An audience is required to validate tokens.',
      );
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, await this.keys(), {
        issuer: this.issuer,
        audience,
        typ: 'at+jwt',
        algorithms,
        clockTolerance: this.options.clockTolerance ?? 5,
        requiredClaims: ['exp', 'iat', 'sub'],
      }));
    } catch (error) {
      if (error instanceof OxigenError && error.code !== 'invalid_token') throw error;
      throw new OxigenError('invalid_token', 'The access token is not valid.');
    }
    if (payload.cnf)
      throw new OxigenError(
        'invalid_token',
        'Sender-constrained tokens need DPoP validation.',
      );
    const scopes =
      typeof payload.scope === 'string' ? payload.scope.split(' ').filter(Boolean) : [];
    const missing = (options.scopes ?? []).filter((scope) => !scopes.includes(scope));
    if (missing.length)
      throw new OxigenError(
        'insufficient_scope',
        `Missing scope: ${missing.join(' ')}.`,
        403,
      );
    return { ...payload, scopes } as AccessTokenClaims;
  }

  /** Validate an ID token for this application (issuer, audience, expiry, nonce when given). */
  async verifyIdToken(token: string, options: { nonce?: string; maxAge?: number } = {}) {
    const { clientId } = this.client();
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, await this.keys(), {
        issuer: this.issuer,
        audience: clientId,
        algorithms,
        clockTolerance: this.options.clockTolerance ?? 5,
        requiredClaims: ['exp', 'iat', 'sub'],
        ...(options.maxAge !== undefined ? { maxTokenAge: options.maxAge } : {}),
      }));
    } catch (error) {
      if (error instanceof OxigenError && error.code !== 'invalid_id_token') throw error;
      throw new OxigenError('invalid_id_token', 'The ID token is not valid.');
    }
    if (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== clientId)
      throw new OxigenError(
        'invalid_id_token',
        'The ID token was issued to another party.',
      );
    if (
      options.nonce !== undefined &&
      !sameText(String(payload.nonce ?? ''), options.nonce)
    )
      throw new OxigenError('invalid_id_token', 'The ID token nonce does not match.');
    return payload as IdTokenClaims;
  }

  /**
   * Express / Connect middleware. Reads `Authorization: Bearer …`, validates the access token and
   * sets `req.auth` to its claims; otherwise answers 401 (or 403 for missing scopes) with an
   * RFC 6750 `WWW-Authenticate` header.
   */
  requireAuth(options: { audience?: string | string[]; scopes?: string[] } = {}) {
    return async (
      request: {
        headers: Record<string, string | string[] | undefined>;
        auth?: AccessTokenClaims;
      },
      response: {
        statusCode: number;
        setHeader(name: string, value: string): unknown;
        end(body?: string): unknown;
      },
      next: (error?: unknown) => void,
    ) => {
      const header = request.headers.authorization;
      const match =
        typeof header === 'string'
          ? /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header)
          : null;
      const refuse = (status: number, error: string, description: string) => {
        response.statusCode = status;
        response.setHeader(
          'WWW-Authenticate',
          `Bearer error="${error}", error_description="${description}"`,
        );
        response.setHeader('Content-Type', 'application/json');
        response.end(JSON.stringify({ error, error_description: description }));
      };
      if (!match) return refuse(401, 'invalid_token', 'A bearer token is required.');
      try {
        request.auth = await this.verifyAccessToken(match[1]!, options);
        next();
      } catch (error) {
        if (error instanceof OxigenError && error.code === 'insufficient_scope')
          return refuse(403, 'insufficient_scope', 'The token lacks a required scope.');
        if (error instanceof OxigenError && error.code === 'invalid_token')
          return refuse(401, 'invalid_token', 'The access token is not valid.');
        next(error);
      }
    };
  }

  // ---------------------------------------------------------------- sign-in

  /**
   * Start sign-in. Store the returned transaction server-side (for example in an encrypted HttpOnly
   * cookie) and redirect the browser to `url`.
   */
  async authorizationUrl(options: {
    redirectUri: string;
    scopes?: string[];
    audience?: string;
    prompt?: 'login' | 'consent' | 'none';
    loginHint?: string;
  }) {
    const { clientId } = this.client();
    const { authorization_endpoint } = await this.metadata();
    const transaction: LoginTransaction = {
      state: random(),
      nonce: random(),
      codeVerifier: random(),
      redirectUri: options.redirectUri,
      createdAt: Math.floor(Date.now() / 1000),
    };
    const url = new URL(authorization_endpoint);
    const scopes = options.scopes ?? ['openid', 'profile', 'email', 'offline_access'];
    if (!scopes.includes('openid'))
      throw new OxigenError('configuration_error', 'Sign-in requires the openid scope.');
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: options.redirectUri,
      scope: scopes.join(' '),
      state: transaction.state,
      nonce: transaction.nonce,
      code_challenge: challengeOf(transaction.codeVerifier),
      code_challenge_method: 'S256',
      ...(options.audience ? { resource: options.audience } : {}),
      ...(options.prompt ? { prompt: options.prompt } : {}),
      ...(options.loginHint ? { login_hint: options.loginHint } : {}),
    }).toString();
    try {
      await this.transactions.save(this.transactionKey(transaction.state), {
        ...transaction,
      });
    } catch {
      throw new OxigenError(
        'transaction_store_error',
        'The sign-in request could not be saved.',
      );
    }
    return { url: url.href, transaction };
  }

  /**
   * Complete sign-in on your redirect URI. `callbackUrl` is the full URL the browser returned to;
   * `transaction` is what `authorizationUrl` returned. The transaction is single use.
   */
  async handleCallback(
    callbackUrl: string | URL,
    transaction: LoginTransaction,
  ): Promise<Session> {
    let url: URL;
    try {
      url = new URL(callbackUrl);
    } catch {
      throw new OxigenError('invalid_state', 'The sign-in callback URL is invalid.');
    }
    const parameters = url.searchParams;
    const now = Math.floor(Date.now() / 1000);
    if (
      typeof transaction?.nonce !== 'string' ||
      transaction.nonce.length < 32 ||
      transaction.nonce.length > 512 ||
      typeof transaction.codeVerifier !== 'string' ||
      transaction.codeVerifier.length < 43 ||
      transaction.codeVerifier.length > 128 ||
      typeof transaction?.state !== 'string' ||
      !transaction.state ||
      transaction.state.length > 512 ||
      !Number.isSafeInteger(transaction.createdAt) ||
      transaction.createdAt > now + (this.options.clockTolerance ?? 5) ||
      now - transaction.createdAt > transactionLifetime ||
      parameters.getAll('state').length !== 1 ||
      ['code', 'iss', 'error'].some((key) => parameters.getAll(key).length > 1) ||
      parameters.has('code') === parameters.has('error') ||
      !sameText(parameters.get('state') ?? '', transaction.state)
    )
      throw new OxigenError(
        'invalid_state',
        'The sign-in response does not match this sign-in.',
      );
    const iss = parameters.get('iss');
    if (iss !== null) {
      let matches = false;
      try {
        matches = normalizeIssuer(iss) === this.issuer;
      } catch {
        /* Untrusted callback input. */
      }
      if (!matches)
        throw new OxigenError(
          'issuer_mismatch',
          'The response came from a different issuer.',
        );
    }
    let redirect: URL;
    try {
      redirect = new URL(transaction.redirectUri);
    } catch {
      throw new OxigenError('invalid_state', 'The sign-in redirect is invalid.');
    }
    if (
      url.protocol !== redirect.protocol ||
      url.host !== redirect.host ||
      url.pathname !== redirect.pathname ||
      url.hash ||
      [...redirect.searchParams].some(
        ([key, value]) =>
          parameters.getAll(key).length !== 1 || parameters.get(key) !== value,
      )
    )
      throw new OxigenError('invalid_state', 'The sign-in redirect does not match.');
    let saved: LoginTransaction | undefined;
    try {
      saved = await this.transactions.consume(this.transactionKey(transaction.state));
    } catch {
      throw new OxigenError(
        'transaction_store_error',
        'The sign-in request could not be consumed.',
      );
    }
    if (
      !saved ||
      saved.createdAt !== transaction.createdAt ||
      saved.redirectUri !== transaction.redirectUri ||
      typeof saved.state !== 'string' ||
      typeof saved.nonce !== 'string' ||
      typeof saved.codeVerifier !== 'string' ||
      typeof transaction.nonce !== 'string' ||
      typeof transaction.codeVerifier !== 'string' ||
      !sameText(saved.state, transaction.state) ||
      !sameText(saved.nonce, transaction.nonce) ||
      !sameText(saved.codeVerifier, transaction.codeVerifier)
    )
      throw new OxigenError(
        'invalid_state',
        'The sign-in request was already used or does not match.',
      );
    const bound = { ...saved };
    const error = parameters.get('error');
    if (error)
      throw new OxigenError(
        error === 'login_required' ? 'login_required' : 'authorization_error',
        `Sign-in did not complete (${error}).`,
        undefined,
        error,
      );
    const code = parameters.get('code');
    if (!code) throw new OxigenError('authorization_error', 'The response has no code.');
    const result = await this.tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: bound.redirectUri,
      code_verifier: bound.codeVerifier,
    });
    if (typeof result.id_token !== 'string')
      throw new OxigenError('invalid_id_token', 'The token response has no ID token.');
    return this.session(result, bound.nonce);
  }

  private async session(
    result: Record<string, unknown>,
    nonce?: string,
    previous?: Session,
  ) {
    const idToken =
      typeof result.id_token === 'string' ? result.id_token : previous?.idToken;
    let user = previous?.user;
    if (typeof result.id_token === 'string') {
      user = await this.verifyIdToken(result.id_token, nonce ? { nonce } : {});
      if (previous?.user && previous.user.sub !== user.sub)
        throw new OxigenError(
          'invalid_id_token',
          'The refreshed session belongs to someone else.',
        );
    }
    return {
      accessToken: result.access_token as string,
      ...(idToken ? { idToken } : {}),
      ...(typeof result.refresh_token === 'string'
        ? { refreshToken: result.refresh_token }
        : previous?.refreshToken
          ? { refreshToken: previous.refreshToken }
          : {}),
      expiresAt:
        Math.floor(Date.now() / 1000) +
        (typeof result.expires_in === 'number' ? result.expires_in : 300),
      scope: typeof result.scope === 'string' ? result.scope : (previous?.scope ?? ''),
      tokenType: typeof result.token_type === 'string' ? result.token_type : 'Bearer',
      ...(user ? { user } : {}),
    } satisfies Session;
  }

  /**
   * Refresh a session. Refresh tokens rotate: store the returned session and discard the old one.
   * Throws `login_required` when the refresh token is no longer valid (signed out, revoked, expired).
   */
  async refresh(session: Session | string, options: { scopes?: string[] } = {}) {
    const previous = typeof session === 'string' ? undefined : session;
    const refreshToken = typeof session === 'string' ? session : session.refreshToken;
    if (!refreshToken)
      throw new OxigenError('login_required', 'This session has no refresh token.');
    const result = await this.tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      ...(options.scopes ? { scope: options.scopes.join(' ') } : {}),
    });
    return this.session(result, undefined, previous);
  }

  /** Returns a session that is valid for at least `leeway` seconds, refreshing when needed. */
  async ensureFresh(session: Session, leeway = 30) {
    return session.expiresAt - leeway > Math.floor(Date.now() / 1000)
      ? session
      : this.refresh(session);
  }

  /** Machine-to-machine access token (client credentials grant) for a registered API. */
  async clientCredentials(options: { audience: string; scopes?: string[] }) {
    if (!this.options.clientSecret)
      throw new OxigenError('configuration_error', 'clientSecret is required.');
    const result = await this.tokenRequest({
      grant_type: 'client_credentials',
      resource: options.audience,
      ...(options.scopes?.length ? { scope: options.scopes.join(' ') } : {}),
    });
    return {
      accessToken: result.access_token as string,
      expiresAt:
        Math.floor(Date.now() / 1000) +
        (typeof result.expires_in === 'number' ? result.expires_in : 300),
      scope: typeof result.scope === 'string' ? result.scope : '',
    };
  }

  /** Revoke a refresh or access token (RFC 7009). */
  async revoke(token: string, hint?: 'refresh_token' | 'access_token') {
    const { clientId, clientSecret } = this.client();
    const { revocation_endpoint } = await this.metadata();
    if (!revocation_endpoint)
      throw new OxigenError(
        'configuration_error',
        'The issuer does not offer revocation.',
      );
    const body = new URLSearchParams({
      token,
      ...(hint ? { token_type_hint: hint } : {}),
    });
    const headers: Record<string, string> = {
      'content-type': 'application/x-www-form-urlencoded',
    };
    if (clientSecret)
      headers.authorization = `Basic ${Buffer.from(
        `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
      ).toString('base64')}`;
    else body.set('client_id', clientId);
    const response = await this.request(revocation_endpoint, {
      method: 'POST',
      headers,
      body,
    });
    if (!response.ok)
      throw new OxigenError(
        'token_error',
        'The token could not be revoked.',
        response.status,
      );
  }

  /** RP-initiated logout URL; redirect the browser there after clearing your own session. */
  async logoutUrl(
    options: { idTokenHint?: string; postLogoutRedirectUri?: string } = {},
  ) {
    const { end_session_endpoint } = await this.metadata();
    if (!end_session_endpoint)
      throw new OxigenError('configuration_error', 'The issuer does not offer logout.');
    const url = new URL(end_session_endpoint);
    if (options.idTokenHint) url.searchParams.set('id_token_hint', options.idTokenHint);
    if (this.options.clientId) url.searchParams.set('client_id', this.options.clientId);
    if (options.postLogoutRedirectUri)
      url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri);
    return url.href;
  }
}

/** Management API: `/api/v1/users` on your workspace issuer, authenticated with an API key. */
class ManagementResource {
  constructor(
    private readonly client: Oxigen,
    private readonly apiKey?: string,
  ) {}

  protected async call<T>(method: string, path: string, body?: unknown): Promise<T> {
    if (!this.apiKey)
      throw new OxigenError(
        'configuration_error',
        'apiKey is required for the management API.',
      );
    const response = await this.client.request(`${this.client.issuer}/api/v1${path}`, {
      method,
      headers: {
        authorization: `Bearer ${this.apiKey}`,
        accept: 'application/json',
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const result = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok) {
      const error = typeof result.error === 'string' ? result.error : 'api_error';
      const description =
        typeof result.error_description === 'string' ? result.error_description : error;
      throw new OxigenError('api_error', description, response.status, error);
    }
    return result as T;
  }
}

export class UsersApi extends ManagementResource {
  private static id(value: string) {
    if (!/^[0-9a-f-]{36}$/.test(value))
      throw new OxigenError('configuration_error', 'User IDs are UUIDs.');
    return value;
  }

  /** Pages through users ordered by id; pass `next` back as `after`. Needs users:read. */
  list(
    options: {
      email?: string;
      status?: 'active' | 'pending' | 'suspended';
      limit?: number;
      after?: string;
    } = {},
  ) {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(options))
      if (value !== undefined) query.set(key, String(value));
    const suffix = query.size ? `?${query}` : '';
    return this.call<{ users: ManagedUser[]; next: string | null }>(
      'GET',
      `/users${suffix}`,
    );
  }
  /** Iterates over every user (handles paging). Needs users:read. */
  async *all(options: { status?: 'active' | 'pending' | 'suspended' } = {}) {
    let after: string | undefined;
    do {
      const page = await this.list({
        ...options,
        limit: 100,
        ...(after ? { after } : {}),
      });
      yield* page.users;
      after = page.next ?? undefined;
    } while (after);
  }
  /** Needs users:read. */
  get(id: string) {
    return this.call<ManagedUser>('GET', `/users/${UsersApi.id(id)}`);
  }
  /** Finds a user by email, or null. Needs users:read. */
  async findByEmail(email: string) {
    const page = await this.list({ email, limit: 1 });
    return page.users[0] ?? null;
  }
  /**
   * Creates a pending user with the workspace member role. They become active the first time they
   * sign in with an email code (the application must allow email sign-in). Needs users:write.
   */
  create(user: {
    email: string;
    /** Optional initial password; email verification remains required before password sign-in. */
    password?: string;
    given_name?: string;
    family_name?: string;
    name?: string;
  }) {
    return this.call<ManagedUser>('POST', '/users', user);
  }
  /** Needs users:write. */
  update(
    id: string,
    changes: { given_name?: string; family_name?: string; name?: string },
  ) {
    return this.call<ManagedUser>('PATCH', `/users/${UsersApi.id(id)}`, changes);
  }
  /** Queue a native enrollment invitation; needs users:invite. A queued result is not delivery confirmation. */
  invite(
    id: string,
    options: { locale?: 'en' | 'fr' | 'de' | 'es' | 'tr' | 'ja' | 'zh' } = {},
  ) {
    return this.call<UserInvitation>(
      'POST',
      `/users/${UsersApi.id(id)}/invitation`,
      options,
    );
  }
  /** Observe delivery status without retrieving an enrollment link; needs users:invite. */
  invitation(id: string) {
    return this.call<UserInvitation>('GET', `/users/${UsersApi.id(id)}/invitation`);
  }

  /** Ends every session and token of the user at once. Needs users:suspend. */
  suspend(id: string) {
    return this.call<ManagedUser>('POST', `/users/${UsersApi.id(id)}/suspend`);
  }
  /** Needs users:suspend. */
  reactivate(id: string) {
    return this.call<ManagedUser>('POST', `/users/${UsersApi.id(id)}/reactivate`);
  }
  /** Permanently erases the user's personal data. Cannot be undone. Needs users:delete. */
  delete(id: string) {
    return this.call<{ id: string; deleted: true }>(
      'DELETE',
      `/users/${UsersApi.id(id)}`,
    );
  }
}

export function createOxigen(options: OxigenOptions) {
  return new Oxigen(options);
}

export type UserInvitation = {
  user_id: string;
  state: 'queued' | 'sending' | 'sent' | 'failed' | 'unknown';
  last_sent_at: string | null;
  attempts: number;
};

export type ManagedGroup = {
  id: string;
  slug: string;
  name: string;
  description: string;
  enabled: boolean;
  created_at: string;
};
export type ManagedRole = {
  id: string;
  key: string;
  label: string;
  enabled: boolean;
  permissions: string[];
};
export type GroupMember = { user_id: string; email: string };
export type UserRoleAssignment = {
  id: string;
  key: string;
  label: string;
  enabled: boolean;
  source: 'direct' | 'group' | 'role';
  expires_at: string | null;
};
type InventoryOptions = { limit?: number; after?: string };
function inventorySuffix(options: InventoryOptions) {
  const query = new URLSearchParams();
  if (options.limit !== undefined) query.set('limit', String(options.limit));
  if (options.after !== undefined) query.set('after', options.after);
  return query.size ? `?${query}` : '';
}
function inventoryId(id: string) {
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id)
  )
    throw new OxigenError('configuration_error', 'Resource IDs must be UUIDs.');
  return id;
}
export class GroupsApi extends ManagementResource {
  list(options: InventoryOptions = {}) {
    return this.call<{ groups: ManagedGroup[]; next: string | null }>(
      'GET',
      `/groups${inventorySuffix(options)}`,
    );
  }
  get(id: string) {
    return this.call<ManagedGroup>('GET', `/groups/${inventoryId(id)}`);
  }
  /** Active members of a group, ordered by user id. Needs groups:read. */
  members(id: string, options: InventoryOptions = {}) {
    return this.call<{ members: GroupMember[]; next: string | null }>(
      'GET',
      `/groups/${inventoryId(id)}/members${inventorySuffix(options)}`,
    );
  }
  /** Adds a member (idempotent). Groups granting administrative roles are refused. Needs groups:write. */
  addMember(id: string, userId: string) {
    return this.call<{ group_id: string; user_id: string }>(
      'POST',
      `/groups/${inventoryId(id)}/members`,
      { user_id: inventoryId(userId) },
    );
  }
  /** Removes a member (idempotent). Needs groups:write. */
  removeMember(id: string, userId: string) {
    return this.call<{ group_id: string; user_id: string; removed: true }>(
      'DELETE',
      `/groups/${inventoryId(id)}/members/${inventoryId(userId)}`,
    );
  }
  async *all() {
    let after: string | undefined;
    do {
      const page = await this.list({ limit: 100, ...(after ? { after } : {}) });
      yield* page.groups;
      after = page.next ?? undefined;
    } while (after);
  }
}
export class RolesApi extends ManagementResource {
  list(options: InventoryOptions = {}) {
    return this.call<{ roles: ManagedRole[]; next: string | null }>(
      'GET',
      `/roles${inventorySuffix(options)}`,
    );
  }
  get(id: string) {
    return this.call<ManagedRole>('GET', `/roles/${inventoryId(id)}`);
  }
  /** A person's active roles and their source. Needs roles:read. */
  forUser(userId: string) {
    return this.call<{ roles: UserRoleAssignment[] }>(
      'GET',
      `/users/${inventoryId(userId)}/roles`,
    );
  }
  /** Assigns an end-user role directly (idempotent). Needs roles:write. */
  assign(userId: string, roleId: string) {
    return this.call<{ roles: UserRoleAssignment[] }>(
      'POST',
      `/users/${inventoryId(userId)}/roles`,
      { role_id: inventoryId(roleId) },
    );
  }
  /** Revokes a direct end-user role assignment (idempotent). Needs roles:write. */
  revoke(userId: string, roleId: string) {
    return this.call<{ roles: UserRoleAssignment[] }>(
      'DELETE',
      `/users/${inventoryId(userId)}/roles/${inventoryId(roleId)}`,
    );
  }
  async *all() {
    let after: string | undefined;
    do {
      const page = await this.list({ limit: 100, ...(after ? { after } : {}) });
      yield* page.roles;
      after = page.next ?? undefined;
    } while (after);
  }
}
