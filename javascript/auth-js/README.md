# @oxigen-ca/auth-js

Oxigen Auth for browser apps (single-page apps). It signs people in with the authorization code flow and PKCE. It checks state, nonce and the issuer (RFC 9207), and verifies ID tokens against the issuer's keys. Tokens stay in memory, refresh automatically with rotation, and sign-out ends the Oxigen session too.

```sh
npm install @oxigen-ca/auth-js
```

In the Oxigen Tenant portal, register a **Single-page app** with your redirect URI. It has no client secret. Then:

```ts
import { createOxigenClient } from '@oxigen-ca/auth-js';

const auth = createOxigenClient({
  issuer: 'https://login.example.com',
  clientId: 'YOUR_CLIENT_ID',
  redirectUri: 'https://app.example.com/callback',
  postLogoutRedirectUri: 'https://app.example.com/',
  scopes: ['openid', 'profile', 'email', 'offline_access'],
  audience: 'https://api.example.com', // optional: your registered API
});

await auth.loginWithRedirect({ appState: { returnTo: '/orders' } }); // "Sign in"
const { appState } = await auth.handleRedirectCallback(); // on /callback
const user = auth.getUser(); // verified claims
const token = await auth.getAccessToken(); // refreshed automatically
await auth.logout(); // "Sign out"
```

Errors throw `OxigenAuthError` with one of these codes:

- `invalid_state`
- `issuer_mismatch`
- `authorization_error`
- `token_error`
- `invalid_id_token`
- `login_required`
- `discovery_failed`

For React, use [`@oxigen-ca/auth-react`](https://www.npmjs.com/package/@oxigen-ca/auth-react). For server-side apps and APIs, use [`@oxigen-ca/auth-nextjs`](https://www.npmjs.com/package/@oxigen-ca/auth-nextjs) or [`@oxigen-ca/auth-node`](https://www.npmjs.com/package/@oxigen-ca/auth-node).

For guides for every platform, see **Developers → Documentation** on the Oxigen website.

Angular21.2 and Vue3.5 applications can use `@oxigen-ca/auth-angular` and `@oxigen-ca/auth-vue`. Both share the same browser protocol processing; see their package guides for providers/plugins and route guards. Framework authors can use `OxigenBrowserSession` for idempotent callback readiness, subscriptions, local return paths and disposal; guards control presentation only and never replace API token/permission validation.

Authentication URLs require HTTPS (HTTP loopback is allowed for local development); token requests refuse redirects. ID tokens require issuer, audience, subject, expiration and issued-at claims, with nonce and authorized-party checks. A new authorization can explicitly select another account; refresh must retain the original subject. Failed discovery can be retried. Optional persisted state and PKCE transactions are isolated by both issuer and client ID. Old issuer-unbound storage records are ignored after upgrade; sign in again rather than adopting unverified records. Tokens remain in memory by default.
