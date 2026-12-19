import { createRemoteJWKSet, customFetch, jwtVerify, type JWTPayload } from 'jose';

/**
 * Oxigen Auth browser SDK (SDK-004). Authorization code flow with PKCE (S256) for public clients:
 * state and nonce checks, RFC 9207 `iss` check, ID tokens verified against the issuer's JWKS,
 * tokens kept in memory by default, refresh-token rotation and RP-initiated logout.
 */
export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;
export type OxigenClientOptions = {
  /** Your workspace issuer, e.g. https://login.example.com */
  issuer: string;
  clientId: string;
  redirectUri: string;
  scopes?: string[];
  /** Resource indicator (RFC 8707) of the API your access tokens are for. */
  audience?: string;
  postLogoutRedirectUri?: string;
  /** Where the short-lived sign-in transaction is kept (default sessionStorage). */
  storage?: StorageLike;
  /** Keep tokens in `storage` across reloads (default: memory only). */
  persistTokens?: boolean;
  fetch?: typeof fetch;
  navigate?: (url: string) => void;
  now?: () => number;
};
export type User = JWTPayload & {
  email?: string;
  name?: string;
  preferred_username?: string;
};
type Tokens = {
  accessToken: string;
  idToken: string;
  refreshToken?: string;
  expiresAt: number;
  scope: string;
  user: User;
};
type Discovery = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  end_session_endpoint?: string;
  authorization_response_iss_parameter_supported?: boolean;
};

export class OxigenAuthError extends Error {
  constructor(
    readonly code:
      | 'discovery_failed'
      | 'invalid_state'
      | 'issuer_mismatch'
      | 'authorization_error'
      | 'token_error'
      | 'invalid_id_token'
      | 'login_required',
    message: string,
  ) {
    super(message);
  }
}

const memory = (): StorageLike => {
  const values = new Map<string, string>();
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => void values.set(key, value),
    removeItem: (key) => void values.delete(key),
  };
};
const base64Url = (bytes: Uint8Array) => {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
};
const random = () => base64Url(crypto.getRandomValues(new Uint8Array(32)));

function secureUrl(value: string) {
  const url = new URL(value);
  if (
    (url.protocol !== 'https:' &&
      !(
        url.protocol === 'http:' &&
        ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
      )) ||
    url.username ||
    url.password ||
    url.hash
  )
    throw new TypeError('Authentication URLs must use HTTPS (HTTP loopback is allowed).');
  return url;
}

export class OxigenClient {
  private readonly options: Required<Pick<OxigenClientOptions, 'scopes'>> &
    OxigenClientOptions;
  private readonly storage: StorageLike;
  private readonly http: typeof fetch;
  private discovery?: Promise<Discovery>;
  private jwks?: ReturnType<typeof createRemoteJWKSet>;
  private tokens?: Tokens;
  private refreshing?: Promise<string>;
  /** Invalidates in-flight responses whenever local authentication is replaced or cleared. */
  private generation = 0;
  private readonly listeners = new Set<(user: User | undefined) => void>();
  private readonly key: string;

  constructor(options: OxigenClientOptions) {
    const issuer = secureUrl(options.issuer);
    if (issuer.search) throw new TypeError('The issuer must not contain a query.');
    secureUrl(options.redirectUri);
    if (options.postLogoutRedirectUri) secureUrl(options.postLogoutRedirectUri);
    this.options = {
      scopes: ['openid', 'profile', 'email'],
      ...options,
      issuer: issuer.href.replace(/\/$/, ''),
    };
    if (!this.options.scopes.includes('openid'))
      throw new TypeError('The openid scope is required.');
    this.storage =
      options.storage ??
      (typeof sessionStorage === 'undefined' ? memory() : sessionStorage);
    this.http = options.fetch ?? fetch.bind(globalThis);
    this.key = `oxigen.auth.${encodeURIComponent(this.options.issuer)}:${encodeURIComponent(this.options.clientId)}`;
    if (options.persistTokens) {
      const saved = this.storage.getItem(`${this.key}.tokens`);
      if (saved)
        try {
          this.tokens = JSON.parse(saved) as Tokens;
        } catch {
          this.storage.removeItem(`${this.key}.tokens`);
        }
    }
  }

  private now() {
    return this.options.now?.() ?? Date.now();
  }

  private metadata() {
    this.discovery ??= (async () => {
      const response = await this.http(
        `${this.options.issuer}/.well-known/openid-configuration`,
        {
          headers: { accept: 'application/json' },
          redirect: 'error',
        },
      );
      const document = (response.ok ? await response.json() : undefined) as
        Discovery | undefined;
      // The discovery document must name exactly the configured issuer (OpenID Discovery §4.3).
      if (!document || document.issuer.replace(/\/$/, '') !== this.options.issuer) {
        this.discovery = undefined;
        throw new OxigenAuthError(
          'discovery_failed',
          'The issuer configuration could not be loaded.',
        );
      }
      try {
        secureUrl(document.authorization_endpoint);
        secureUrl(document.token_endpoint);
        secureUrl(document.jwks_uri);
        if (document.end_session_endpoint) secureUrl(document.end_session_endpoint);
      } catch {
        throw new OxigenAuthError(
          'discovery_failed',
          'The issuer configuration could not be loaded.',
        );
      }
      this.jwks = createRemoteJWKSet(new URL(document.jwks_uri), {
        [customFetch]: (url: string, init: RequestInit) =>
          this.http(url, { ...init, redirect: 'error' }),
      });
      return document;
    })().catch((failure: unknown) => {
      this.discovery = undefined;
      throw failure instanceof OxigenAuthError
        ? failure
        : new OxigenAuthError(
            'discovery_failed',
            'The issuer configuration could not be loaded.',
          );
    });
    return this.discovery;
  }

  /** The authorization URL for a new sign-in (also stores the PKCE transaction). */
  async buildAuthorizeUrl(
    options: {
      prompt?: string;
      uiLocales?: string;
      loginHint?: string;
      appState?: unknown;
    } = {},
  ) {
    const generation = this.generation;
    const metadata = await this.metadata();
    this.requireGeneration(generation);
    const verifier = random();
    const state = random();
    const nonce = random();
    const challenge = base64Url(
      new Uint8Array(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)),
      ),
    );
    this.requireGeneration(generation);
    this.storage.setItem(
      `${this.key}.transaction`,
      JSON.stringify({
        verifier,
        state,
        nonce,
        appState: options.appState ?? null,
        createdAt: this.now(),
      }),
    );
    const url = new URL(metadata.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: this.options.clientId,
      redirect_uri: this.options.redirectUri,
      scope: this.options.scopes.join(' '),
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      ...(this.options.audience ? { resource: this.options.audience } : {}),
      ...(options.prompt ? { prompt: options.prompt } : {}),
      ...(options.uiLocales ? { ui_locales: options.uiLocales } : {}),
      ...(options.loginHint ? { login_hint: options.loginHint } : {}),
    }).toString();
    return url.href;
  }

  async loginWithRedirect(options?: Parameters<OxigenClient['buildAuthorizeUrl']>[0]) {
    const generation = this.generation;
    const url = await this.buildAuthorizeUrl(options);
    this.requireGeneration(generation);
    (this.options.navigate ?? ((target) => window.location.assign(target)))(url);
  }

  /** Completes sign-in on the redirect URI; returns the app state passed to loginWithRedirect. */
  async handleRedirectCallback(
    url = typeof location === 'undefined' ? '' : location.href,
  ) {
    const started = this.generation;
    const metadata = await this.metadata();
    this.requireGeneration(started);
    const received = new URL(url);
    const parameters = received.searchParams;
    const saved = this.storage.getItem(`${this.key}.transaction`);
    this.storage.removeItem(`${this.key}.transaction`);
    const transaction = saved
      ? (JSON.parse(saved) as {
          verifier: string;
          state: string;
          nonce: string;
          appState: unknown;
          createdAt: number;
        })
      : undefined;
    if (
      !transaction ||
      parameters.get('state') !== transaction.state ||
      this.now() - transaction.createdAt > 600_000
    )
      throw new OxigenAuthError(
        'invalid_state',
        'This sign-in response does not match a request from this browser.',
      );
    const iss = parameters.get('iss');
    if (
      (iss ??
        (metadata.authorization_response_iss_parameter_supported
          ? ''
          : metadata.issuer)) !== metadata.issuer
    )
      throw new OxigenAuthError(
        'issuer_mismatch',
        'The response came from an unexpected issuer.',
      );
    if (parameters.get('error'))
      throw new OxigenAuthError(
        'authorization_error',
        parameters.get('error_description') ?? parameters.get('error')!,
      );
    const code = parameters.get('code');
    if (!code)
      throw new OxigenAuthError(
        'authorization_error',
        'No authorization code was returned.',
      );
    const generation = ++this.generation;
    this.refreshing = undefined;
    await this.exchange(
      {
        grant_type: 'authorization_code',
        code,
        redirect_uri: this.options.redirectUri,
        code_verifier: transaction.verifier,
      },
      transaction.nonce,
      generation,
    );
    return { appState: transaction.appState };
  }

  private async exchange(
    parameters: Record<string, string>,
    nonce?: string,
    generation = this.generation,
  ) {
    const previous = this.tokens;
    const metadata = await this.metadata();
    this.requireGeneration(generation);
    const response = await this.http(metadata.token_endpoint, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: new URLSearchParams({
        client_id: this.options.clientId,
        ...parameters,
      }).toString(),
    });
    const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    this.requireGeneration(generation);
    if (
      !response.ok ||
      typeof body.access_token !== 'string' ||
      !body.access_token ||
      /[\s\u0000-\u001f\u007f]/.test(body.access_token) ||
      typeof body.token_type !== 'string' ||
      body.token_type.toLowerCase() !== 'bearer' ||
      (body.expires_in !== undefined &&
        (typeof body.expires_in !== 'number' ||
          !Number.isSafeInteger(body.expires_in) ||
          body.expires_in <= 0 ||
          !Number.isSafeInteger(this.now() + body.expires_in * 1000)))
    )
      throw new OxigenAuthError(
        parameters.grant_type === 'refresh_token' ? 'login_required' : 'token_error',
        typeof body.error_description === 'string'
          ? body.error_description
          : 'The token request was refused.',
      );
    const idToken =
      typeof body.id_token === 'string'
        ? body.id_token
        : parameters.grant_type === 'refresh_token'
          ? previous?.idToken
          : undefined;
    if (!idToken)
      throw new OxigenAuthError('invalid_id_token', 'No ID token was returned.');
    let user: User;
    try {
      const verified = await jwtVerify(idToken, this.jwks!, {
        issuer: metadata.issuer,
        audience: this.options.clientId,
        requiredClaims: ['iss', 'aud', 'sub', 'exp', 'iat'],
        currentDate: new Date(this.now()),
        // A refreshed ID token keeps the original authentication; the nonce is checked at sign-in.
        clockTolerance: 30,
      });
      const claims = verified.payload;
      if (
        typeof claims.sub !== 'string' ||
        !claims.sub ||
        typeof claims.iat !== 'number' ||
        claims.iat > this.now() / 1000 + 30 ||
        typeof claims.exp !== 'number' ||
        claims.exp <= claims.iat ||
        (claims.azp !== undefined && claims.azp !== this.options.clientId) ||
        (Array.isArray(claims.aud) &&
          claims.aud.length > 1 &&
          claims.azp !== this.options.clientId)
      )
        throw new Error('claims');
      if (nonce !== undefined && verified.payload.nonce !== nonce)
        throw new Error('nonce');
      if (
        parameters.grant_type === 'refresh_token' &&
        previous &&
        verified.payload.sub !== previous.user.sub
      )
        throw new Error('subject');
      user = verified.payload as User;
    } catch {
      throw new OxigenAuthError(
        'invalid_id_token',
        'The ID token could not be verified.',
      );
    }
    this.requireGeneration(generation);
    this.tokens = {
      accessToken: body.access_token,
      idToken,
      refreshToken:
        typeof body.refresh_token === 'string'
          ? body.refresh_token
          : previous?.refreshToken,
      expiresAt:
        this.now() + (typeof body.expires_in === 'number' ? body.expires_in : 300) * 1000,
      scope: typeof body.scope === 'string' ? body.scope : this.options.scopes.join(' '),
      user,
    };
    if (this.options.persistTokens)
      this.storage.setItem(`${this.key}.tokens`, JSON.stringify(this.tokens));
    this.emit();
  }

  isAuthenticated() {
    return !!this.tokens;
  }

  getUser() {
    return this.tokens?.user;
  }

  /** A valid access token, refreshed (with rotation) when it expires within 30 seconds. */
  async getAccessToken() {
    if (!this.tokens) throw new OxigenAuthError('login_required', 'Sign in first.');
    if (this.tokens.expiresAt - this.now() > 30_000) return this.tokens.accessToken;
    if (!this.tokens.refreshToken) {
      this.clear();
      throw new OxigenAuthError('login_required', 'The session expired; sign in again.');
    }
    // Concurrent callers share one refresh: rotated refresh tokens are single use.
    if (!this.refreshing) {
      const generation = this.generation;
      const refreshing = this.exchange(
        { grant_type: 'refresh_token', refresh_token: this.tokens.refreshToken },
        undefined,
        generation,
      )
        .then(() => {
          this.requireGeneration(generation);
          return this.tokens!.accessToken;
        })
        .catch((error) => {
          // A response for a signed-out/replaced session cannot erase its successor.
          if (generation === this.generation) this.clear();
          throw error;
        })
        .finally(() => {
          if (this.refreshing === refreshing) this.refreshing = undefined;
        });
      this.refreshing = refreshing;
    }
    return this.refreshing;
  }

  /** Signs out locally and at Oxigen Auth (RP-initiated logout). */
  async logout(options: { returnTo?: string } = {}) {
    const idToken = this.tokens?.idToken;
    this.clear();
    const generation = this.generation;
    const metadata = await this.metadata();
    if (generation !== this.generation) return;
    if (!metadata.end_session_endpoint) return;
    const url = new URL(metadata.end_session_endpoint);
    url.search = new URLSearchParams({
      client_id: this.options.clientId,
      ...(idToken ? { id_token_hint: idToken } : {}),
      ...((options.returnTo ?? this.options.postLogoutRedirectUri)
        ? {
            post_logout_redirect_uri: (options.returnTo ??
              this.options.postLogoutRedirectUri)!,
          }
        : {}),
    }).toString();
    (this.options.navigate ?? ((target) => window.location.assign(target)))(url.href);
  }

  onChange(listener: (user: User | undefined) => void) {
    this.listeners.add(listener);
    return () => void this.listeners.delete(listener);
  }

  private clear() {
    this.generation += 1;
    this.refreshing = undefined;
    this.tokens = undefined;
    this.storage.removeItem(`${this.key}.tokens`);
    this.storage.removeItem(`${this.key}.transaction`);
    this.emit();
  }

  private requireGeneration(generation: number) {
    if (generation !== this.generation)
      throw new OxigenAuthError(
        'login_required',
        'The local session changed; sign in again.',
      );
  }

  private emit() {
    for (const listener of this.listeners) listener(this.tokens?.user);
  }
}

export function createOxigenClient(options: OxigenClientOptions) {
  return new OxigenClient(options);
}

export {
  OxigenBrowserSession,
  oxigenReturnPath,
  type OxigenBrowserState,
  type OxigenBrowserSessionOptions,
} from './browser-session.js';
