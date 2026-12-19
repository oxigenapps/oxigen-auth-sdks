/**
 * Oxigen Auth for React Native and Expo (SDK-005).
 *
 * Public (native) clients sign in through the system browser with the authorization code flow and
 * PKCE (RFC 8252), never an embedded web view. The SDK has no dependencies; the app supplies two
 * small adapters:
 *
 * - `openAuthSession(url, redirectUri)` opens the system browser and resolves with the callback
 *   URL (for example `WebBrowser.openAuthSessionAsync` from expo-web-browser).
 * - `storage` keeps the session in the platform's secure store (for example expo-secure-store or
 *   react-native-keychain). Tokens are never written anywhere else.
 *
 * ID tokens are checked for issuer, audience, nonce and expiry; their signature is verified with
 * the issuer's keys when the runtime provides WebCrypto (crypto.subtle), and otherwise relies on the
 * TLS-protected direct token response (OpenID Connect Core §3.1.3.7).
 */

export type SecureStorage = {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
};

/**
 * The WebCrypto subset the SDK uses. `globalThis.crypto` satisfies it; on Hermes, build it from
 * expo-crypto (`getRandomValues` and `digest`). Without importKey/verify the ID token signature
 * check relies on the TLS-protected direct token response (OpenID Connect Core §3.1.3.7).
 */
export type CryptoProvider = {
  getRandomValues(array: Uint8Array): Uint8Array;
  subtle: {
    digest(algorithm: 'SHA-256', data: BufferSource): Promise<ArrayBuffer>;
    importKey?: SubtleCrypto['importKey'];
    verify?: SubtleCrypto['verify'];
  };
};

export type OxigenMobileOptions = {
  issuer: string;
  clientId: string;
  /** A private-use scheme (`com.example.app:/callback`) or a claimed https link. */
  redirectUri: string;
  scopes?: string[];
  /** Your registered API identifier; access tokens are then issued for that API (RFC 8707 `resource`). */
  audience?: string;
  storage: SecureStorage;
  openAuthSession: (url: string, redirectUri: string) => Promise<string | null>;
  fetch?: typeof fetch;
  /** Defaults to globalThis.crypto (getRandomValues and subtle.digest are required). */
  crypto?: CryptoProvider;
  /** Refresh this many seconds before expiry (default 60). */
  refreshLeewaySeconds?: number;
};

export type Session = {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  expiresAt: number;
  scope?: string;
  claims: Record<string, unknown>;
};

export type OxigenMobileErrorCode =
  | 'configuration_error'
  | 'discovery_failed'
  | 'cancelled'
  | 'invalid_state'
  | 'issuer_mismatch'
  | 'authorization_error'
  | 'token_error'
  | 'invalid_id_token'
  | 'login_required'
  | 'network_error';

export class OxigenMobileError extends Error {
  constructor(
    readonly code: OxigenMobileErrorCode,
    message: string,
    readonly status?: number,
    readonly error?: string,
  ) {
    super(message);
    this.name = 'OxigenMobileError';
  }
}

type Discovery = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  revocation_endpoint?: string;
  end_session_endpoint?: string;
};

const base64url = (bytes: Uint8Array) => {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const decodeSegment = (segment: string) => {
  const binary = atob(segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
};
const sameString = (a: string, b: string) => {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let index = 0; index < a.length; index++) difference |= a.charCodeAt(index) ^ b.charCodeAt(index);
  return difference === 0;
};

export class OxigenMobile {
  readonly issuer: string;
  private readonly options: OxigenMobileOptions;
  private readonly http: typeof fetch;
  private readonly crypto: CryptoProvider;
  private discovery?: Promise<Discovery>;
  private refreshing?: Promise<Session>;
  private readonly storageKey: string;

  constructor(options: OxigenMobileOptions) {
    let issuer: URL;
    try {
      issuer = new URL(options.issuer);
    } catch {
      throw new OxigenMobileError('configuration_error', 'issuer must be an https URL.');
    }
    const local = ['localhost', '127.0.0.1'].includes(issuer.hostname);
    if (!(issuer.protocol === 'https:' || (local && issuer.protocol === 'http:')) || issuer.search || issuer.hash)
      throw new OxigenMobileError('configuration_error', 'issuer must be an https URL.');
    if (!options.clientId || !options.redirectUri) throw new OxigenMobileError('configuration_error', 'clientId and redirectUri are required.');
    if (/^https?:\/\//.test(options.redirectUri) && !options.redirectUri.startsWith('https://'))
      throw new OxigenMobileError('configuration_error', 'redirectUri must use a private-use scheme or https.');
    const runtime = options.crypto ?? (globalThis as { crypto?: CryptoProvider }).crypto;
    if (!runtime?.getRandomValues || !runtime.subtle?.digest)
      throw new OxigenMobileError('configuration_error', 'A WebCrypto implementation (getRandomValues and subtle.digest) is required.');
    this.issuer = options.issuer.replace(/\/+$/, '');
    this.options = options;
    this.http = options.fetch ?? fetch;
    this.crypto = runtime;
    this.storageKey = `oxigen.session.${this.issuer}.${options.clientId}`;
  }

  private async request(url: string, init?: RequestInit) {
    try {
      return await this.http(url, { ...init, redirect: 'error' });
    } catch {
      throw new OxigenMobileError('network_error', 'Oxigen could not be reached.');
    }
  }

  private metadata() {
    this.discovery ??= (async () => {
      const response = await this.request(`${this.issuer}/.well-known/openid-configuration`, { headers: { accept: 'application/json' } });
      const document = (await response.json().catch(() => undefined)) as Discovery | undefined;
      if (!response.ok || !document?.authorization_endpoint || !document.token_endpoint) throw new OxigenMobileError('discovery_failed', 'The issuer metadata could not be loaded.');
      if (document.issuer.replace(/\/+$/, '') !== this.issuer) throw new OxigenMobileError('issuer_mismatch', 'The metadata names a different issuer.');
      return document;
    })().catch((error) => {
      this.discovery = undefined;
      throw error;
    });
    return this.discovery;
  }

  private random() {
    return base64url(this.crypto.getRandomValues(new Uint8Array(32)));
  }

  private async tokenRequest(parameters: Record<string, string>) {
    const { token_endpoint } = await this.metadata();
    const response = await this.request(token_endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({ ...parameters, client_id: this.options.clientId }).toString(),
    });
    const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok || typeof body.access_token !== 'string') {
      const error = typeof body.error === 'string' ? body.error : undefined;
      throw new OxigenMobileError(error === 'invalid_grant' ? 'login_required' : 'token_error', String(body.error_description ?? error ?? 'The token request failed.'), response.status, error);
    }
    return body as { access_token: string; refresh_token?: string; id_token?: string; expires_in?: number; scope?: string };
  }

  private async verifyIdToken(token: string, nonce?: string) {
    const [headerSegment, payloadSegment, signatureSegment] = token.split('.');
    if (!headerSegment || !payloadSegment || !signatureSegment) throw new OxigenMobileError('invalid_id_token', 'The ID token is malformed.');
    let header: Record<string, unknown>;
    let claims: Record<string, unknown>;
    try {
      header = JSON.parse(new TextDecoder().decode(decodeSegment(headerSegment)));
      claims = JSON.parse(new TextDecoder().decode(decodeSegment(payloadSegment)));
    } catch {
      throw new OxigenMobileError('invalid_id_token', 'The ID token is malformed.');
    }
    if (header.alg !== 'RS256') throw new OxigenMobileError('invalid_id_token', 'Only RS256 ID tokens are accepted.');
    if (this.crypto.subtle.importKey && this.crypto.subtle.verify) {
      const { jwks_uri } = await this.metadata();
      const keys = (await (await this.request(jwks_uri)).json().catch(() => ({}))) as { keys?: (JsonWebKey & { kid?: string })[] };
      const jwk = keys.keys?.find((key) => key.kid === header.kid && key.kty === 'RSA');
      if (!jwk) throw new OxigenMobileError('invalid_id_token', 'The ID token was signed with an unknown key.');
      const key = await this.crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
      const valid = await this.crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decodeSegment(signatureSegment), new TextEncoder().encode(`${headerSegment}.${payloadSegment}`));
      if (!valid) throw new OxigenMobileError('invalid_id_token', 'The ID token signature is not valid.');
    }
    const now = Math.floor(Date.now() / 1000);
    const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (claims.iss !== this.issuer) throw new OxigenMobileError('invalid_id_token', 'The ID token was issued by another issuer.');
    if (!audience.includes(this.options.clientId)) throw new OxigenMobileError('invalid_id_token', 'The ID token is for another application.');
    if (typeof claims.exp !== 'number' || claims.exp + 5 < now) throw new OxigenMobileError('invalid_id_token', 'The ID token has expired.');
    if (nonce !== undefined && (typeof claims.nonce !== 'string' || !sameString(claims.nonce, nonce))) throw new OxigenMobileError('invalid_id_token', 'The ID token nonce does not match.');
    return claims;
  }

  private async store(tokens: Awaited<ReturnType<OxigenMobile['tokenRequest']>>, claims: Record<string, unknown>, previous?: Session) {
    const session: Session = {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token ?? previous?.refreshToken,
      idToken: tokens.id_token ?? previous?.idToken,
      expiresAt: Math.floor(Date.now() / 1000) + (tokens.expires_in ?? 300),
      scope: tokens.scope ?? previous?.scope,
      claims,
    };
    await this.options.storage.setItem(this.storageKey, JSON.stringify(session));
    return session;
  }

  /** Full sign-in through the system browser. Resolves with the stored session. */
  async signIn(options: { prompt?: 'login' | 'select_account'; loginHint?: string } = {}) {
    const metadata = await this.metadata();
    const state = this.random();
    const nonce = this.random();
    const verifier = this.random();
    const challenge = base64url(new Uint8Array(await this.crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
    const query = new URLSearchParams({
      client_id: this.options.clientId,
      redirect_uri: this.options.redirectUri,
      response_type: 'code',
      scope: (this.options.scopes ?? ['openid', 'profile', 'email', 'offline_access']).join(' '),
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      ...(this.options.audience ? { resource: this.options.audience } : {}),
      ...(options.prompt ? { prompt: options.prompt } : {}),
      ...(options.loginHint ? { login_hint: options.loginHint } : {}),
    });
    const callback = await this.options.openAuthSession(`${metadata.authorization_endpoint}?${query}`, this.options.redirectUri);
    if (!callback) throw new OxigenMobileError('cancelled', 'Sign-in was cancelled.');
    if (!callback.startsWith(this.options.redirectUri)) throw new OxigenMobileError('invalid_state', 'The browser returned to an unexpected address.');
    const params = new URL(callback.replace(/^[a-z][a-z0-9+.-]*:\/*/i, 'https://callback/')).searchParams;
    if (!sameString(params.get('state') ?? '', state)) throw new OxigenMobileError('invalid_state', 'The sign-in response does not belong to this request.');
    if (params.has('iss') && params.get('iss')!.replace(/\/+$/, '') !== this.issuer) throw new OxigenMobileError('issuer_mismatch', 'The response came from another issuer (RFC 9207).');
    if (params.has('error')) throw new OxigenMobileError(params.get('error') === 'access_denied' ? 'cancelled' : 'authorization_error', params.get('error_description') ?? params.get('error')!, undefined, params.get('error')!);
    const code = params.get('code');
    if (!code) throw new OxigenMobileError('authorization_error', 'The response has no authorization code.');
    const tokens = await this.tokenRequest({ grant_type: 'authorization_code', code, redirect_uri: this.options.redirectUri, code_verifier: verifier });
    if (!tokens.id_token) throw new OxigenMobileError('invalid_id_token', 'No ID token was returned.');
    return this.store(tokens, await this.verifyIdToken(tokens.id_token, nonce));
  }

  /** The stored session, or null. */
  async getSession(): Promise<Session | null> {
    const raw = await this.options.storage.getItem(this.storageKey);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as Session;
    } catch {
      await this.options.storage.removeItem(this.storageKey);
      return null;
    }
  }

  /** A current access token, refreshed when it is about to expire. Throws login_required when sign-in is needed. */
  async getAccessToken() {
    const session = await this.getSession();
    if (!session) throw new OxigenMobileError('login_required', 'Sign in first.');
    if (session.expiresAt - (this.options.refreshLeewaySeconds ?? 60) > Math.floor(Date.now() / 1000)) return session.accessToken;
    return (await this.refresh()).accessToken;
  }

  /** Rotate the refresh token (concurrent callers share one request). */
  refresh() {
    this.refreshing ??= (async () => {
      const session = await this.getSession();
      if (!session?.refreshToken) throw new OxigenMobileError('login_required', 'Sign in again.');
      try {
        const tokens = await this.tokenRequest({ grant_type: 'refresh_token', refresh_token: session.refreshToken });
        const claims = tokens.id_token ? await this.verifyIdToken(tokens.id_token) : session.claims;
        return await this.store(tokens, claims, session);
      } catch (error) {
        if (error instanceof OxigenMobileError && error.code === 'login_required') await this.options.storage.removeItem(this.storageKey);
        throw error;
      }
    })().finally(() => {
      this.refreshing = undefined;
    });
    return this.refreshing;
  }

  /** Revoke the refresh token at Oxigen and forget the session. Returns the logout URL (optional to open). */
  async signOut() {
    const session = await this.getSession();
    await this.options.storage.removeItem(this.storageKey);
    if (!session) return null;
    const metadata = await this.metadata();
    if (metadata.revocation_endpoint && session.refreshToken)
      await this.request(metadata.revocation_endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: session.refreshToken, token_type_hint: 'refresh_token', client_id: this.options.clientId }).toString(),
      }).catch(() => undefined);
    return metadata.end_session_endpoint && session.idToken
      ? `${metadata.end_session_endpoint}?${new URLSearchParams({ id_token_hint: session.idToken, client_id: this.options.clientId })}`
      : null;
  }
}

export function createOxigenMobile(options: OxigenMobileOptions) {
  return new OxigenMobile(options);
}
