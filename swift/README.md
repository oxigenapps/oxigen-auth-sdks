# OxigenAuth for Swift

iOS 16+ and macOS 13+. No third-party dependencies.

In Xcode choose **File → Add Package Dependencies** and enter `https://github.com/oxigenapps/oxigen-auth-swift`, or add it to `Package.swift`:

```swift
.package(url: "https://github.com/oxigenapps/oxigen-auth-swift", from: "0.1.0")
// target dependency: .product(name: "OxigenAuth", package: "oxigen-auth-swift")
```

```swift
import OxigenAuth

let oxigen = try OxigenClient(
    issuer: "https://login.example.com",
    clientId: "YOUR_CLIENT_ID",
    redirectURI: URL(string: "com.example.app:/callback")!,
    audience: "https://api.example.com",
    presenter: WebAuthenticationPresenter { window }
)
let session = try await oxigen.signIn()
let token = try await oxigen.accessToken()
```

Sessions are stored in the Keychain (this device only, after first unlock). Full guide: the Oxigen developer documentation, chapter "Native mobile SDKs".

Licensed under Apache-2.0.
