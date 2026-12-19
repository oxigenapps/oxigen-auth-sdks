# @oxigen-ca/auth-react

React bindings for [`@oxigen-ca/auth-js`](https://www.npmjs.com/package/@oxigen-ca/auth-js). It provides a provider, a hook and a route guard. Requires React 18 or later.

```sh
npm install @oxigen-ca/auth-react
```

```tsx
import { OxigenProvider, useOxigen, RequireAuth } from '@oxigen-ca/auth-react';

<OxigenProvider
  issuer="https://login.example.com"
  clientId="YOUR_CLIENT_ID"
  redirectUri={`${window.location.origin}/callback`}
  scopes={['openid', 'profile', 'email', 'offline_access']}
  audience="https://api.example.com"
>
  <RequireAuth fallback={<p>Redirecting to sign-in…</p>}>
    <App />
  </RequireAuth>
</OxigenProvider>;

function Header() {
  const { user, isAuthenticated, login, logout, getAccessToken } = useOxigen();
  return isAuthenticated ? (
    <button onClick={() => logout()}>Sign out {user?.email}</button>
  ) : (
    <button onClick={() => login()}>Sign in</button>
  );
}
```

The provider completes the sign-in callback when the page loads. To route afterwards, pass `onRedirectCallback={(appState) => …}`.

For guides for every platform, see **Developers → Documentation** on the Oxigen website.
