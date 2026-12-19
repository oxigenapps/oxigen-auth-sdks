import * as oidc from 'openid-client';
import { base64url, EncryptJWT, jwtDecrypt } from 'jose';

/**
 * Oxigen Auth for Next.js server applications (SDK-004): confidential-client authorization code
 * flow with PKCE, ID token checks by openid-client, and sessions in an encrypted (A256GCM),
 * HttpOnly, SameSite=Lax cookie. Mount `handlers` at app/auth/[action]/route.ts and call
 * `getSession(request)` in server code.
 */
export type OxigenNextOptions = {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Public origin of your app, e.g. https://app.example.com */
  baseUrl: string;
  /** 32 random bytes, base64url (keep it in your secret store). */
  secret: string;
  scopes?: string[];
  audience?: string;
  sessionSeconds?: number;
  /** Testing only: custom fetch and plain-HTTP issuers on localhost. */
  fetch?: typeof fetch;
};
export type OxigenSession = {
  user: { sub: string; email?: string; name?: string; [claim: string]: unknown };
  accessToken: string;
  expiresAt: number;
  idToken: string;
};

const sessionCookie = 'oxigen_session';
const flowCookie = 'oxigen_flow';

export function oxigenAuth(options: OxigenNextOptions) {
  const key = base64url.decode(options.secret);
  if (key.length !== 32)
    throw new TypeError('secret must be 32 bytes, base64url encoded.');
  const base = new URL(options.baseUrl);
  const secure = base.protocol === 'https:';
  const redirectUri = new URL('/auth/callback', base).href;
  const scopes = options.scopes ?? ['openid', 'profile', 'email'];
  let configuration: Promise<oidc.Configuration> | undefined;
  const client = () =>
    (configuration ??= oidc
      .discovery(
        new URL(options.issuer),
        options.clientId,
        { id_token_signed_response_alg: 'RS256' },
        oidc.ClientSecretBasic(options.clientSecret),
        {
          ...(options.fetch
            ? {
                [oidc.customFetch]: (url: string, init: oidc.CustomFetchOptions) =>
                  options.fetch!(url, init as RequestInit),
              }
            : {}),
          ...(new URL(options.issuer).protocol === 'http:'
            ? { execute: [oidc.allowInsecureRequests] }
            : {}),
        },
      )
      .catch((error: unknown) => {
        configuration = undefined;
        throw error;
      }));
  const seal = (payload: Record<string, unknown>, seconds: number) =>
    new EncryptJWT(payload)
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
      .setIssuedAt()
      .setExpirationTime(`${seconds}s`)
      .encrypt(key);
  const open = async (value: string | undefined) => {
    if (!value) return undefined;
    try {
      return (await jwtDecrypt(value, key)).payload as Record<string, unknown>;
    } catch {
      return undefined;
    }
  };
  const cookie = (request: Request, name: string) =>
    request.headers
      .get('cookie')
      ?.split(';')
      .map((part) => part.trim().split('='))
      .find(([cookieName]) => cookieName === name)?.[1];
  const setCookie = (name: string, value: string, seconds: number) =>
    `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${seconds}${secure ? '; Secure' : ''}`;
  const redirect = (location: string, cookies: string[] = []) => {
    const headers = new Headers({ location, 'cache-control': 'no-store' });
    for (const value of cookies) headers.append('set-cookie', value);
    return new Response(null, { status: 303, headers });
  };
  const safeReturn = (value: string | null) =>
    value && value.startsWith('/') && !value.startsWith('//') && !value.includes('\\')
      ? value
      : '/';

  async function login(request: Request) {
    const config = await client();
    const verifier = oidc.randomPKCECodeVerifier();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri: redirectUri,
      scope: scopes.join(' '),
      state,
      nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      ...(options.audience ? { resource: options.audience } : {}),
    });
    const returnTo = safeReturn(new URL(request.url).searchParams.get('returnTo'));
    return redirect(url.href, [
      setCookie(flowCookie, await seal({ verifier, state, nonce, returnTo }, 600), 600),
    ]);
  }

  async function callback(request: Request) {
    const flow = await open(cookie(request, flowCookie));
    const clearFlow = setCookie(flowCookie, '', 0);
    if (!flow)
      return new Response('Sign-in expired. Start again.', {
        status: 400,
        headers: { 'set-cookie': clearFlow },
      });
    const config = await client();
    // Rebuild the callback URL on the public origin (apps usually run behind a proxy).
    const incoming = new URL(request.url);
    const current = new URL(`/auth/callback${incoming.search}`, base);
    try {
      const tokens = await oidc.authorizationCodeGrant(config, current, {
        pkceCodeVerifier: String(flow.verifier),
        expectedState: String(flow.state),
        expectedNonce: String(flow.nonce),
        idTokenExpected: true,
      });
      const claims = tokens.claims()!;
      const sessionSeconds = options.sessionSeconds ?? 8 * 3600;
      const session = await seal(
        {
          user: claims,
          accessToken: tokens.access_token,
          expiresAt: Date.now() + (tokens.expires_in ?? 300) * 1000,
          idToken: tokens.id_token!,
        },
        sessionSeconds,
      );
      return redirect(new URL(String(flow.returnTo ?? '/'), base).href, [
        clearFlow,
        setCookie(sessionCookie, session, sessionSeconds),
      ]);
    } catch {
      return new Response('Sign-in could not be completed. Start again.', {
        status: 400,
        headers: { 'set-cookie': clearFlow },
      });
    }
  }

  async function logout(request: Request) {
    const session = await open(cookie(request, sessionCookie));
    const config = await client();
    const clear = setCookie(sessionCookie, '', 0);
    if (!config.serverMetadata().end_session_endpoint)
      return redirect(base.href, [clear]);
    const url = oidc.buildEndSessionUrl(config, {
      post_logout_redirect_uri: base.href,
      ...(session?.idToken ? { id_token_hint: String(session.idToken) } : {}),
    });
    return redirect(url.href, [clear]);
  }

  /** The signed-in person's session, or undefined (expired access tokens are treated as signed out). */
  async function getSession(request: Request): Promise<OxigenSession | undefined> {
    const session = await open(cookie(request, sessionCookie));
    if (
      !session ||
      typeof session.expiresAt !== 'number' ||
      session.expiresAt <= Date.now()
    )
      return undefined;
    return session as unknown as OxigenSession;
  }

  return {
    getSession,
    /** GET handler for app/auth/[action]/route.ts: login, callback, logout. */
    handlers: {
      async GET(
        request: Request,
        context?: { params?: Promise<{ action?: string }> | { action?: string } },
      ) {
        const action =
          (await context?.params)?.action ??
          new URL(request.url).pathname.split('/').filter(Boolean).at(-1);
        if (action === 'login') return login(request);
        if (action === 'callback') return callback(request);
        if (action === 'logout') return logout(request);
        return new Response('Not found', { status: 404 });
      },
    },
  };
}
