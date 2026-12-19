# @oxigen-ca/auth-angular

Angular21.2 bindings for Oxigen Auth. Register a **Single-page app** in your Tenant portal, with exact callback and sign-out return URLs and your API's allowed scopes. No client secret belongs in Angular code.

```sh
npm install @oxigen-ca/auth-angular
```

Provide authentication once in `app.config.ts` (or `bootstrapApplication`):

```ts
import { ApplicationConfig } from '@angular/core';
import { provideRouter } from '@angular/router';
import { provideOxigenAuth, oxigenAuthGuard } from '@oxigen-ca/auth-angular';
import { HomeComponent } from './home.component';
import { ProfileComponent } from './profile.component';

export const appConfig: ApplicationConfig = {
  providers: [
    provideOxigenAuth({
      issuer: 'https://login.example.com',
      clientId: 'YOUR_CLIENT_ID',
      redirectUri: 'http://localhost:5173/callback',
      postLogoutRedirectUri: 'http://localhost:5173/',
      scopes: ['openid', 'profile', 'email', 'offline_access', 'profile:read'],
      audience: 'https://api.example.com',
    }),
    provideRouter([
      { path: 'profile', component: ProfileComponent, canActivate: [oxigenAuthGuard] },
      { path: '**', component: HomeComponent },
    ]),
  ],
};
```

The initializer completes a callback once before initial routing. It validates state, issuer, PKCE, signature, audience and nonce through `@oxigen-ca/auth-js`. It removes callback parameters after success and restores a local path passed as `appState`. Error callbacks set `error()` and cancel protected routing; show a retry button instead of repeatedly redirecting. Leave the callback and error routes unguarded.

```ts
import { Component, inject } from '@angular/core';
import { OxigenAuthService } from '@oxigen-ca/auth-angular';

@Component({
  selector: 'app-account',
  standalone: true,
  template: `
    @if (auth.error()) {
      <p role="alert">Sign-in failed. Please try again.</p>
    }
    @if (auth.isAuthenticated()) {
      <p>Welcome {{ auth.user()?.name ?? auth.user()?.email }}</p>
      <button (click)="signOut()">Sign out</button>
    } @else {
      <button (click)="signIn()" [disabled]="auth.isLoading()">Sign in</button>
    }
  `,
})
export class AccountComponent {
  readonly auth = inject(OxigenAuthService);
  async signIn() {
    try {
      await this.auth.login({ appState: '/profile' });
    } catch {
      /* error() is set */
    }
  }
  async signOut() {
    try {
      await this.auth.logout();
    } catch {
      /* local tokens are already cleared */
    }
  }
}
```

Call your own API with an access token:

```ts
const token = await this.auth.getAccessToken();
const response = await fetch('https://api.example.com/whoami', {
  headers: { Authorization: `Bearer ${token}` },
});
if (response.status === 401) throw new Error('Sign in again.');
if (response.status === 403) throw new Error('This action is not permitted.');
if (!response.ok) throw new Error('The request failed.');
const profile = await response.json();
```

`getAccessToken()` refreshes near expiry and shares one rotation among concurrent callers. It clears local authentication if refresh fails. Never send tokens to a URL supplied by an untrusted user. The API must independently verify issuer, audience, signature, expiry and scopes; route guards only control presentation.

Read-only signals: `isLoading()`, `isAuthenticated()`, `user()`, `error()`. Methods: `initialize()` (idempotent), `login(options?)`, `logout(options?)`, `getAccessToken()`, `requireAuth(localReturnPath)`. `oxigenAuthMatchGuard` can guard lazy routes. An optional `onRedirectCallback(appState)` may use your Router; validate app state with `oxigenReturnPath` from `@oxigen-ca/auth-js` before navigating. Alternatively provide `{ client: yourOxigenClient }` instead of configuration to reuse one existing browser client.

SSR is anonymous: no browser client, storage, network authentication or redirect is created on the server. Do not share a client between requests. Invoke sign-in/token actions only in the browser. The owning injector disposes listeners on destruction and late callback completions cannot update a destroyed view. Tokens stay in memory by default; only short-lived PKCE transaction data uses session storage. Use HTTPS outside localhost, register deployed URLs exactly, keep callback URLs out of analytics, and avoid token logging.
