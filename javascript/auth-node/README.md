# @oxigen-ca/auth-node

Oxigen Auth for Node.js servers (Node 20+). It covers:

- Signing people in to server-side web apps.
- Checking JWT access tokens in your API, with Express middleware.
- Refreshing sessions.
- Machine-to-machine tokens.
- Managing users through the management API.

```sh
npm install @oxigen-ca/auth-node
```

```ts
import { createOxigen } from '@oxigen-ca/auth-node';

const oxigen = createOxigen({
  issuer: 'https://login.example.com', // your workspace sign-in address
  clientId: process.env.AUTH_CLIENT_ID,
  clientSecret: process.env.AUTH_CLIENT_SECRET, // web and service applications
  apiKey: process.env.AUTH_API_KEY, // only needed for oxigen.users
  audience: 'https://api.example.com', // your registered API, for token validation
});
```

Keep the client secret and API key on your server, in environment variables or a secret manager. Never put them in browser or mobile code.

## Protect an API

```ts
app.use('/orders', oxigen.requireAuth({ scopes: ['orders:read'] }));
app.get('/orders', (req, res) => res.json(listOrders(req.auth.sub)));

// or directly:
const claims = await oxigen.verifyAccessToken(token, { scopes: ['orders:read'] });
```

The middleware rejects a token and returns a `WWW-Authenticate` error (401, or 403 for a missing scope) when:

- its signature doesn't match the workspace's published keys;
- its issuer, audience or expiry is wrong;
- it isn't an access token (RFC 9068);
- it lacks a required scope.

Keys are fetched and cached automatically.

## Sign people in (server-side web apps)

```ts
// GET /login
const { url, transaction } = await oxigen.authorizationUrl({
  redirectUri: 'https://app.example.com/callback',
});
saveInEncryptedHttpOnlyCookie(transaction);
res.redirect(url);

// GET /callback
const session = await oxigen.handleCallback(
  `https://app.example.com${req.originalUrl}`,
  readAndClearEncryptedCookie(),
);
// session.user.email, session.accessToken, session.refreshToken, session.expiresAt
```

These checks always run:

- PKCE (S256);
- single-use state with a 10-minute window;
- the nonce;
- the RFC 9207 issuer check;
- ID token verification.

## Single-use sign-in transactions

Reuse one `Oxigen` instance for the life of a Node process. It saves pending sign-in transactions in a bounded process-local store (10-minute lifetime, 10,000 pending transactions by default). A callback atomically consumes its transaction before token exchange. Success, a terminal authorization error or a failed exchange cannot reuse it. After a restart, begin a new sign-in.

Keep the returned transaction in your browser-bound, encrypted HttpOnly cookie or server session, and clear it when handling the callback. The SDK's transaction store supplements that browser binding; it does not replace it. Callback host/path, state, time, nonce and verifier must match the saved transaction.

For multiple workers or replicas, configure the same `transactionStore` on every instance. Its `save(key, transaction)` method must retain a private copy for at most 600 seconds, and `consume(key)` must atomically return and delete it. A replay or concurrent loser must return `undefined`. Keys are opaque, namespaced SHA-256 digests for the issuer/client/state. Store failures return `transaction_store_error` without private diagnostics. Never log transactions, which contain the PKCE verifier.

```ts
import { createOxigen, type LoginTransactionStore } from '@oxigen-ca/auth-node';

// Supply your application's shared store, implementing atomic consume and 600-second expiry.
export function createApplicationAuth(transactionStore: LoginTransactionStore) {
  return createOxigen({
    issuer: process.env.AUTH_ISSUER!,
    clientId: process.env.AUTH_CLIENT_ID!,
    clientSecret: process.env.AUTH_CLIENT_SECRET!,
    transactionStore,
  });
}
```

The default store's capacity can be set with `maxPendingTransactions`. Capacity exhaustion rejects new sign-ins without evicting a pending transaction. An unknown, expired, consumed or mismatched transaction returns `invalid_state`; start a fresh sign-in instead of retrying a code exchange.

## Keep sessions fresh

```ts
session = await oxigen.ensureFresh(session); // refreshes when under 30 s remain
session = await oxigen.refresh(session); // always refresh; refresh tokens rotate
```

Store the returned session and discard the old one. If the session has ended (the person signed out, was suspended or deleted, or the token was revoked), refreshing throws an `OxigenError` with code `login_required`.

```ts
await oxigen.revoke(session.refreshToken!, 'refresh_token');
res.redirect(
  await oxigen.logoutUrl({
    idTokenHint: session.idToken,
    postLogoutRedirectUri: 'https://app.example.com/',
  }),
);
```

## Machine-to-machine

```ts
const { accessToken } = await oxigen.clientCredentials({
  audience: 'https://api.example.com',
  scopes: ['orders:read'],
});
```

## Manage users

To get an API key:

1. In the Oxigen Tenant portal, open **Applications**.
2. Select your web or service application.
3. Under **Management API keys**, create a key with the permissions you need.
4. Copy the key. It is shown only once.

| Method                                                                                                        | Permission      |
| ------------------------------------------------------------------------------------------------------------- | --------------- |
| `users.list({ email?, status?, limit?, after? })`, `users.all()`, `users.get(id)`, `users.findByEmail(email)` | `users:read`    |
| `users.create({ email, given_name?, family_name?, name? })`, `users.update(id, …)`                            | `users:write`   |
| `users.suspend(id)`, `users.reactivate(id)`                                                                   | `users:suspend` |
| `users.delete(id)`                                                                                            | `users:delete`  |

```ts
const user = await oxigen.users.create({ email: 'ada@example.com', given_name: 'Ada' });
await oxigen.users.suspend(user.id); // ends every session and token immediately
await oxigen.users.reactivate(user.id);
await oxigen.users.delete(user.id); // permanently erases personal data
```

- **New users** start as `pending`. They become `active` the first time they sign in with an email code, so the application must allow email sign-in.
- **Workspace administrators** can't be suspended or deleted with an API key.
- **Directory-managed users** (provisioned by SCIM) can't be deleted with an API key either.

Each key is limited to 600 requests per minute, and requests count toward your plan's monthly management API allowance.

Errors throw `OxigenError` with:

- `status`: the HTTP status;
- `error`: a machine-readable code, e.g. `user_exists`, `insufficient_scope`, `administrator_protected`, `identity_limit_reached`, `rate_limited`.

### HTTP API

If you don't use Node, call the API directly at `https://<your issuer>/api/v1`, with `Authorization: Bearer oxk_…`:

| Request                       | Effect            |
| ----------------------------- | ----------------- |
| `GET /users`                  | List users        |
| `GET /users/{id}`             | Get one user      |
| `POST /users`                 | Create a user     |
| `PATCH /users/{id}`           | Update a user     |
| `POST /users/{id}/suspend`    | Suspend a user    |
| `POST /users/{id}/reactivate` | Reactivate a user |
| `DELETE /users/{id}`          | Delete a user     |

Bodies and responses are JSON. Errors are `{ "error": "…", "error_description": "…" }`.

## User management OpenAPI

Import the public contract with `import { createManagementOpenApi } from '@oxigen-ca/auth-node/openapi'`, or download `/api/v1/openapi.json` from your workspace issuer. It describes the thirteen supported user, group and role operations, required API key permissions, JSON bodies, pagination, response fields and errors. The customer documentation includes a schema/request explorer that generates terminal commands without collecting an API key. Keep the API key in your server secret store; these operations are not authenticated with a user's access token. Creating a user may include an optional initial password from your server; email verification is still required before password sign-in, and the response never contains the password. Invitations are separate.

### Create a person with an initial password

```ts
const user = await oxigen.users.create({
  email: 'ada@example.com',
  name: 'Ada Lovelace',
  password: process.env.NEW_USER_PASSWORD,
});
```

Keep the initial password only in your trusted server secret/input handling. It needs at least 15 Unicode characters and at most 1024 UTF-8 bytes, and must satisfy the workspace's breach policy. The account is pending and its email is unverified. The person must verify the address before using password sign-in; the workspace must enable that sign-in method. A 422 indicates an invalid/refused password; a 409 `password_policy_changed` means policy changed during creation and the operation created no user. Reusing an existing email returns 409 and never overwrites its credential. No password/hash appears in the response.

### Invite an existing pending person

```ts
// Issue a separate server API key with users:invite, plus users:write to create people.
const user = await oxigen.users.create({ email: 'ada@example.com', name: 'Ada' });
const invitation = await oxigen.users.invite(user.id, { locale: 'fr' });
// invitation.state is queued; this does not claim email delivery.
const status = await oxigen.users.invitation(user.id);
```

The enrollment link goes to the registered workspace portal. The API never accepts a return address or returns the enrollment link/code. Queueing requires a pending, enabled non-administrator member; users:write alone cannot send invitations. Repeated queued/in-flight requests return 409 instead of sending duplicates. Read status using users:invite: queued, sending, sent (provider accepted), failed, or unknown (delivery not confirmed). Review unknown delivery with the recipient before a portal administrator explicitly retries. The courier rechecks the issuing key/application/workspace before sending. Erasing the person cancels unfinished jobs and expires enrollment links.

Creating API keys is a bounded delegation: read-user scopes require member-read authority, and modifying/inviting scopes require member-write authority in addition to application management. Revoked/expired keys and disabled applications/issuers are revalidated inside protected transactions.

### Read groups and roles

Issue an API key with `groups:read` and/or `roles:read`. Those scopes require matching group/role read authority when the key is created. User scopes do not imply access to either inventory.

```ts
const groupPage = await oxigen.groups.list({ limit: 50 });
for await (const group of oxigen.groups.all()) {
  // id, slug, name, description, enabled, created_at
}
const group = await oxigen.groups.get('GROUP_UUID');
const rolePage = await oxigen.roles.list({ limit: 50 });
const role = await oxigen.roles.get('ROLE_UUID');
for await (const role of oxigen.roles.all()) {
  // id, key, label, enabled, permissions
}
```

The APIs return metadata and exact cursor pagination, with at most 100 items per page. Keep `next` as the following request's `after`; it is null at the end. Membership/rule definitions and role assignments are separate from these read operations. A missing or other-workspace resource returns 404. No group or role write endpoint is implied by these methods.
