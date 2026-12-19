# Oxigen Auth server SDKs

Each SDK uses only its platform's standard library (no third-party dependencies). Every SDK covers:

- **Sign-in for server-side web applications.** Authorization code flow with PKCE, `state`, `nonce` and RFC 9207 `iss` checks. ID tokens are verified against the issuer's published keys.
- **Machine tokens.** Client credentials (`resource` is the API identifier), refresh with rotating refresh tokens, and revocation.
- **API protection.** RFC 9068 access tokens are checked for issuer, audience, expiry, `at+jwt` type and required scopes. Supported algorithms: RS256 in every SDK; ES256 in Java, .NET, Go and PHP.
- **Management API.** List, get, find by email, create, update, suspend, reactivate and delete users. Calls use an application API key (`oxk_…`) created in the Tenant portal.

| Language | Package | Install | Location |
|---|---|---|---|
| Python 3.9+ | `oxigen-auth` (PyPI) | `pip install oxigen-auth` | `python/oxigen_auth` |
| Java 17+ | `ca.oxigen:oxigen-auth` (Maven Central) | `implementation("ca.oxigen:oxigen-auth:0.1.0")` | `java/src/main/java` |
| .NET 10 | `Oxigen.Auth` (NuGet) | `dotnet add package Oxigen.Auth` | `dotnet/src/Oxigen.Auth` |
| Go 1.22+ | `go.oxigen.ca/auth/oxigen` | `go get go.oxigen.ca/auth/oxigen` | `go/oxigen` |
| PHP 8.1+ | `oxigen/oxigen-auth` (Packagist) | `composer require oxigen/oxigen-auth` | `php/src` |

## Conformance tests
`tests/security/server-sdks.test.ts` runs the same scenario against a mock issuer that signs real RS256 tokens. Go and PHP run in their official Docker images.

```sh
node --import tsx --test tests/security/server-sdks.test.ts
```

# Mobile SDKs (public clients)

The mobile SDKs sign in through the **system browser** using the authorization code flow with PKCE (RFC 8252). They never use an embedded web view. Each one:

- verifies the ID token: RS256 signature against the issuer's keys, issuer, audience, nonce and expiry;
- stores the session only in the platform's secure store;
- refreshes tokens with rotating refresh tokens, so concurrent callers share one refresh;
- clears the session when a refresh token is rejected;
- revokes the refresh token at sign-out.

| Platform | Install | Location | Browser | Secure store |
|---|---|---|---|---|
| React Native / Expo | `npx expo install @oxigen-ca/auth-react-native` | `react-native/src` | `openAuthSession` adapter (for example `WebBrowser.openAuthSessionAsync`) | `storage` adapter (for example `expo-secure-store`) |
| iOS / macOS (Swift) | SwiftPM: `https://github.com/oxigenapps/oxigen-auth-swift` | `swift` (Swift Package) | `WebAuthenticationPresenter` (`ASWebAuthenticationSession`) | `KeychainStore` (this device only, after first unlock) |
| Android / Kotlin | `implementation("ca.oxigen:oxigen-auth-kotlin:0.1.0")` | `kotlin` | `AuthSessionLauncher`: open a Custom Tab and resume from the redirect activity | `SessionStore`: EncryptedSharedPreferences or a Keystore-backed store |

Android wiring (sketch):

```kotlin
val launcher = AuthSessionLauncher { url, _ ->
    CustomTabsIntent.Builder().build().launchUrl(activity, Uri.parse(url))
    redirects.receive() // a Channel<String> fed by the activity that handles ca.example.app:/oauth/callback
}
val store = object : SessionStore {
    val prefs = EncryptedSharedPreferences.create(context, "oxigen", masterKey, AES256_SIV, AES256_GCM)
    override fun read(key: String) = prefs.getString(key, null)
    override fun write(key: String, value: String) = prefs.edit().putString(key, value).apply()
    override fun delete(key: String) = prefs.edit().remove(key).apply()
}
val oxigen = OxigenClient("https://acme.id.example.com", "oxa_…", "ca.example.app:/oauth/callback", launcher, store, audience = "https://api.example.com")
```

`tests/security/mobile-sdks.test.ts` runs each SDK against the mock issuer. React Native runs in Node, Swift through `swift run`, and Kotlin through the Gradle Docker image.

The Kotlin SDK uses `HttpURLConnection` (Android has no `java.net.http`) and is compiled to Java 11 bytecode. It needs Android minSdk 26 for `java.util.Base64`. The complete Keystore-backed store and Custom Tabs launcher are in the website's "Native mobile SDKs" guide.

# Releasing

Every SDK is released by pushing a `sdk-<id>-v<version>` tag after bumping its manifest version. The `.github/workflows/sdk-release-*.yml` workflows run that SDK's conformance test, wait for approval in the `sdk-release` environment, then publish. They publish to npm, PyPI, NuGet and Maven Central, or to the public Go, PHP and Swift mirrors. One-time registry setup and every command are in [docs/SDK_DISTRIBUTION.md](../docs/SDK_DISTRIBUTION.md).

The server and native SDKs are licensed under Apache-2.0 ([LICENSE](LICENSE)). The npm packages are MIT.
