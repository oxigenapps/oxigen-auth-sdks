# @oxigen-ca/auth-vue

Vue3.5 and Vue Router4.6 bindings for Oxigen Auth: plugin, read-only computed refs and a router guard. Register a **Single-page app**, with exact callback/sign-out return URLs. Browser applications never need a client secret.

```sh
npm install @oxigen-ca/auth-vue
```

Configure once, complete the callback, then create the router so its initial location sees the restored URL:

```ts
import { createApp } from 'vue';
import { createRouter, createWebHistory } from 'vue-router';
import { createOxigenAuth } from '@oxigen-ca/auth-vue';
import App from './App.vue';
import Home from './Home.vue';
import Profile from './Profile.vue';

const auth = createOxigenAuth({
  issuer: 'https://login.example.com',
  clientId: 'YOUR_CLIENT_ID',
  redirectUri: location.origin + '/callback',
  postLogoutRedirectUri: location.origin + '/',
  scopes: ['openid', 'profile', 'email', 'offline_access', 'profile:read'],
  audience: 'https://api.example.com',
});
const app = createApp(App);
app.use(auth);
await auth.ready();
const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/profile', component: Profile, beforeEnter: auth.guard },
    { path: '/:pathMatch(.*)*', component: Home },
  ],
});
app.use(router);
await router.isReady();
app.mount('#app');
```

In a component:

```vue
<script setup lang="ts">
import { useOxigen } from '@oxigen-ca/auth-vue';
const { isLoading, isAuthenticated, user, error, login, logout, getAccessToken } =
  useOxigen();
async function signIn() {
  try {
    await login({ appState: '/profile' });
  } catch {
    /* error ref is set */
  }
}
async function signOut() {
  try {
    await logout();
  } catch {
    /* local tokens are already cleared */
  }
}
async function loadProfile() {
  const token = await getAccessToken();
  const response = await fetch('https://api.example.com/whoami', {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (response.status === 401) throw new Error('Sign in again.');
  if (response.status === 403) throw new Error('This action is not permitted.');
  if (!response.ok) throw new Error('The request failed.');
  return response.json();
}
</script>
<template>
  <p v-if="error" role="alert">Sign-in failed. Please try again.</p>
  <template v-if="isAuthenticated">
    <p>Welcome {{ user?.name ?? user?.email }}</p>
    <button @click="signOut">Sign out</button>
  </template>
  <button v-else :disabled="isLoading" @click="signIn">Sign in</button>
</template>
```

The callback is processed once even if bootstrap and a guard await readiness concurrently. All PKCE/state/issuer/nonce/signature/audience validation stays in `@oxigen-ca/auth-js`. Success removes callback parameters and restores a same-origin local string passed as `appState`; an optional `onRedirectCallback(appState)` can implement custom navigation. Validate it with `oxigenReturnPath` before passing it to a Router. Leave callback/error pages unguarded. An error cancels protected routing and is exposed in `error.value`; offer an explicit retry instead of a redirect loop.

`useOxigen()` returns read-only computed refs `isLoading`, `isAuthenticated`, `user`, `error`, and methods `ready()`, `login(options?)`, `logout(options?)`, `getAccessToken()`, `requireAuth(localReturnPath)`. In JavaScript read refs with `.value`; Vue templates unwrap them. `getAccessToken()` renews near expiry with a single shared rotation for concurrent callers; failed refresh clears authentication. Send an access token only to your trusted API, which must validate its issuer, audience, signature, expiration and scopes. A UI guard is not API authorization.

Use a separate plugin per app/SSR request. SSR renders anonymous state without constructing a browser client, accessing browser storage, making provider calls or redirecting. Authentication actions run only in the browser. App unmount detaches subscriptions, suppresses delayed callback navigation, and makes the plugin unusable; create a fresh plugin to remount. You can pass `{ client: yourOxigenClient }` instead of configuration to reuse an existing browser client. Tokens stay in memory by default; short-lived PKCE transactions use session storage. Use HTTPS outside localhost, keep callback URLs out of analytics, register exact deployed origins and never log tokens.
