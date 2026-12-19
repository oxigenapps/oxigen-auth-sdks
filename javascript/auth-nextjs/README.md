# @oxigen-ca/auth-nextjs

Oxigen Auth for Next.js App Router apps. It is a confidential client: sign-in, callback and logout route handlers, with the session kept in an encrypted (A256GCM), HttpOnly, SameSite=Lax cookie.

```sh
npm install @oxigen-ca/auth-nextjs
```

In the Oxigen Tenant portal, register a **Web application**:

- Redirect URI: `https://app.example.com/auth/callback`
- Sign-out return URI: `https://app.example.com/`

```ts
// lib/auth.ts
import { oxigenAuth } from '@oxigen-ca/auth-nextjs';

export const auth = oxigenAuth({
  issuer: process.env.AUTH_ISSUER!,
  clientId: process.env.AUTH_CLIENT_ID!,
  clientSecret: process.env.AUTH_CLIENT_SECRET!,
  baseUrl: 'https://app.example.com',
  secret: process.env.AUTH_SESSION_SECRET!, // 32 random bytes, base64url
});

// app/auth/[action]/route.ts  →  /auth/login, /auth/callback, /auth/logout
import { auth } from '@/lib/auth';
export const { GET } = auth.handlers;

// In server components and route handlers:
const session = await auth.getSession(request); // { user, accessToken, idToken, expiresAt } | undefined
```

Link to `/auth/login?returnTo=/dashboard` to sign in and to `/auth/logout` to sign out.

`getSession()` returns `undefined` once the access token expires. Send the person through `/auth/login` again: while their Oxigen session is active, they come straight back without signing in again.

For guides for every platform, see **Developers → Documentation** on the Oxigen website.
