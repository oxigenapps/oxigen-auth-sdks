# Oxigen Auth for Kotlin and Android

Android (minSdk 26) and JVM 11+. Depends only on kotlinx-coroutines.

```kotlin
dependencies {
    implementation("ca.oxigen:oxigen-auth-kotlin:0.1.0")
}
```

The app provides two adapters: an `AuthSessionLauncher` that opens a Custom Tab and resumes with the redirect URI, and a `SessionStore` backed by EncryptedSharedPreferences or the Android Keystore.

```kotlin
val oxigen = OxigenClient(
    issuer = "https://login.example.com",
    clientId = "YOUR_CLIENT_ID",
    redirectUri = "com.example.app:/callback",
    launcher = launcher,
    store = store,
    audience = "https://api.example.com",
)
val session = oxigen.signIn()
val token = oxigen.accessToken()
```

Full guide: the Oxigen developer documentation, chapter "Native mobile SDKs".

Licensed under Apache-2.0.
