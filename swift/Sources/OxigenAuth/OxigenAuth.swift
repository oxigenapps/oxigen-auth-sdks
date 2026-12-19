import CryptoKit
import Foundation
import Security
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

/// Oxigen Auth for iOS and macOS apps (SDK-005).
///
/// Native (public) clients sign in through the system browser — `ASWebAuthenticationSession` —
/// with the authorization code flow and PKCE (RFC 8252). Sessions are kept in the Keychain,
/// access tokens are refreshed with rotating refresh tokens, and ID tokens are verified
/// (RS256 signature with the issuer's keys, issuer, audience, nonce and expiry).

public struct OxigenError: Error, Equatable {
    public let code: String
    public let message: String
    public let status: Int?
    public init(_ code: String, _ message: String, status: Int? = nil) {
        self.code = code
        self.message = message
        self.status = status
    }
}

public struct Session: Codable, Equatable {
    public var accessToken: String
    public var refreshToken: String?
    public var idToken: String?
    public var expiresAt: Date
    public var subject: String
    public var email: String?
}

/// Opens the system browser and returns the callback URL (nil when the person cancels).
public protocol AuthSessionPresenter {
    func authenticate(url: URL, callbackScheme: String) async throws -> URL?
}

/// Secure storage for the session.
public protocol SessionStore {
    func read(_ key: String) throws -> Data?
    func write(_ key: String, _ value: Data) throws
    func delete(_ key: String) throws
}

/// Keychain storage, this device only, available after first unlock.
public struct KeychainStore: SessionStore {
    public let service: String
    public init(service: String = "ca.oxigen.auth") { self.service = service }

    private func query(_ key: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: key]
    }

    public func read(_ key: String) throws -> Data? {
        var query = query(key)
        query[kSecReturnData as String] = true
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw OxigenError("storage_error", "The Keychain could not be read (\(status)).") }
        return result as? Data
    }

    public func write(_ key: String, _ value: Data) throws {
        try delete(key)
        var query = query(key)
        query[kSecValueData as String] = value
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw OxigenError("storage_error", "The Keychain could not be written (\(status)).") }
    }

    public func delete(_ key: String) throws {
        let status = SecItemDelete(query(key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw OxigenError("storage_error", "The Keychain could not be updated (\(status)).") }
    }
}

/// In-memory storage (tests and previews only).
public final class MemoryStore: SessionStore {
    private var items: [String: Data] = [:]
    public init() {}
    public func read(_ key: String) throws -> Data? { items[key] }
    public func write(_ key: String, _ value: Data) throws { items[key] = value }
    public func delete(_ key: String) throws { items[key] = nil }
    public var count: Int { items.count }
}

#if canImport(AuthenticationServices) && !os(watchOS) && !os(tvOS)
/// The system browser sheet. `anchor` returns the window to present from.
@MainActor
public final class WebAuthenticationPresenter: NSObject, AuthSessionPresenter, ASWebAuthenticationPresentationContextProviding {
    private let anchor: () -> ASPresentationAnchor
    public init(anchor: @escaping () -> ASPresentationAnchor) { self.anchor = anchor }

    public func authenticate(url: URL, callbackScheme: String) async throws -> URL? {
        try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { callback, error in
                if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
                    continuation.resume(returning: nil)
                } else if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: callback)
                }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = false
            session.start()
        }
    }

    public nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor() }
    }
}
#endif

public final class OxigenClient {
    public let issuer: String
    public let clientId: String
    public let redirectURI: URL
    public let scopes: [String]
    /// Your registered API identifier; access tokens are then issued for that API (RFC 8707 `resource`).
    public let audience: String?
    private let store: SessionStore
    private let presenter: AuthSessionPresenter
    private let http: URLSession
    private var metadata: [String: Any]?
    private var refreshing: Task<Session, Error>?
    private var storageKey: String { "oxigen.session.\(issuer).\(clientId)" }

    public init(issuer: String, clientId: String, redirectURI: URL, scopes: [String] = ["openid", "profile", "email", "offline_access"], audience: String? = nil, store: SessionStore = KeychainStore(), presenter: AuthSessionPresenter, session: URLSession = .shared) throws {
        guard let url = URL(string: issuer), let scheme = url.scheme, url.query == nil, url.fragment == nil,
              scheme == "https" || (scheme == "http" && ["localhost", "127.0.0.1"].contains(url.host ?? "")) else {
            throw OxigenError("configuration_error", "issuer must be an https URL.")
        }
        guard redirectURI.scheme != "http" else { throw OxigenError("configuration_error", "redirectURI must use a private-use scheme or https.") }
        self.issuer = issuer.hasSuffix("/") ? String(issuer.dropLast()) : issuer
        self.clientId = clientId
        self.redirectURI = redirectURI
        self.scopes = scopes
        self.audience = audience
        self.store = store
        self.presenter = presenter
        self.http = session
    }

    // MARK: HTTP

    private func json(_ request: URLRequest) async throws -> (Int, [String: Any]) {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await http.data(for: request)
        } catch {
            throw OxigenError("network_error", "Oxigen could not be reached.")
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        return (status, body)
    }

    private func discovery() async throws -> [String: Any] {
        if let metadata { return metadata }
        let (status, document) = try await json(URLRequest(url: URL(string: "\(issuer)/.well-known/openid-configuration")!))
        guard status == 200, document["authorization_endpoint"] is String, document["token_endpoint"] is String else {
            throw OxigenError("discovery_failed", "The issuer metadata could not be loaded.")
        }
        guard (document["issuer"] as? String)?.trimmingCharacters(in: CharacterSet(charactersIn: "/")) == issuer.trimmingCharacters(in: CharacterSet(charactersIn: "/")) else {
            throw OxigenError("issuer_mismatch", "The metadata names a different issuer.")
        }
        metadata = document
        return document
    }

    private static func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func decode(_ segment: Substring) -> Data? {
        var text = segment.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        text += String(repeating: "=", count: (4 - text.count % 4) % 4)
        return Data(base64Encoded: text)
    }

    private static func random() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        precondition(SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess)
        return base64url(Data(bytes))
    }

    private func tokenRequest(_ parameters: [String: String]) async throws -> [String: Any] {
        guard let endpoint = (try await discovery())["token_endpoint"] as? String, let url = URL(string: endpoint) else {
            throw OxigenError("discovery_failed", "The issuer has no token endpoint.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var components = URLComponents()
        components.queryItems = parameters.merging(["client_id": clientId]) { current, _ in current }.map { URLQueryItem(name: $0.key, value: $0.value) }
        request.httpBody = components.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B").data(using: .utf8)
        let (status, body) = try await json(request)
        guard status == 200, body["access_token"] is String else {
            let error = body["error"] as? String
            throw OxigenError(error == "invalid_grant" ? "login_required" : "token_error", (body["error_description"] as? String) ?? error ?? "The token request failed.", status: status)
        }
        return body
    }

    /// PKCS#1 RSAPublicKey DER for SecKeyCreateWithData.
    private static func rsaKey(n: Data, e: Data) -> SecKey? {
        func integer(_ data: Data) -> Data {
            var bytes = [UInt8](data)
            while bytes.count > 1 && bytes[0] == 0 { bytes.removeFirst() }
            if bytes[0] & 0x80 != 0 { bytes.insert(0, at: 0) }
            return Data([0x02] + length(bytes.count) + bytes)
        }
        func length(_ count: Int) -> [UInt8] {
            if count < 0x80 { return [UInt8(count)] }
            var bytes: [UInt8] = []
            var value = count
            while value > 0 { bytes.insert(UInt8(value & 0xff), at: 0); value >>= 8 }
            return [0x80 | UInt8(bytes.count)] + bytes
        }
        let body = integer(n) + integer(e)
        let der = Data([0x30] + length(body.count)) + body
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPublic]
        return SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil)
    }

    private func verifyIdToken(_ token: String, nonce: String?) async throws -> [String: Any] {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let headerData = Self.decode(parts[0]), let claimsData = Self.decode(parts[1]), let signature = Self.decode(parts[2]),
              let header = (try? JSONSerialization.jsonObject(with: headerData)) as? [String: Any],
              let claims = (try? JSONSerialization.jsonObject(with: claimsData)) as? [String: Any] else {
            throw OxigenError("invalid_id_token", "The ID token is malformed.")
        }
        guard header["alg"] as? String == "RS256" else { throw OxigenError("invalid_id_token", "Only RS256 ID tokens are accepted.") }
        guard let jwksURI = (try await discovery())["jwks_uri"] as? String, let url = URL(string: jwksURI) else {
            throw OxigenError("discovery_failed", "The issuer has no keys.")
        }
        let (_, document) = try await json(URLRequest(url: url))
        guard let jwk = (document["keys"] as? [[String: Any]])?.first(where: { $0["kid"] as? String == header["kid"] as? String && $0["kty"] as? String == "RSA" }),
              let n = (jwk["n"] as? String).flatMap({ Self.decode(Substring($0)) }), let e = (jwk["e"] as? String).flatMap({ Self.decode(Substring($0)) }),
              let key = Self.rsaKey(n: n, e: e) else {
            throw OxigenError("invalid_id_token", "The ID token was signed with an unknown key.")
        }
        let signed = Data("\(parts[0]).\(parts[1])".utf8)
        guard SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256, signed as CFData, signature as CFData, nil) else {
            throw OxigenError("invalid_id_token", "The ID token signature is not valid.")
        }
        let audiences = (claims["aud"] as? [String]) ?? [(claims["aud"] as? String) ?? ""]
        guard claims["iss"] as? String == issuer else { throw OxigenError("invalid_id_token", "The ID token was issued by another issuer.") }
        guard audiences.contains(clientId) else { throw OxigenError("invalid_id_token", "The ID token is for another application.") }
        guard let exp = claims["exp"] as? Double, exp + 5 >= Date().timeIntervalSince1970 else { throw OxigenError("invalid_id_token", "The ID token has expired.") }
        if let nonce, claims["nonce"] as? String != nonce { throw OxigenError("invalid_id_token", "The ID token nonce does not match.") }
        return claims
    }

    private func save(_ tokens: [String: Any], claims: [String: Any], previous: Session? = nil) throws -> Session {
        let session = Session(
            accessToken: tokens["access_token"] as! String,
            refreshToken: (tokens["refresh_token"] as? String) ?? previous?.refreshToken,
            idToken: (tokens["id_token"] as? String) ?? previous?.idToken,
            expiresAt: Date().addingTimeInterval((tokens["expires_in"] as? Double) ?? 300),
            subject: (claims["sub"] as? String) ?? previous?.subject ?? "",
            email: (claims["email"] as? String) ?? previous?.email
        )
        try store.write(storageKey, try JSONEncoder().encode(session))
        return session
    }

    // MARK: Public API

    /// Sign in through the system browser.
    public func signIn(prompt: String? = nil, loginHint: String? = nil) async throws -> Session {
        let document = try await discovery()
        let state = Self.random(), nonce = Self.random(), verifier = Self.random()
        let challenge = Self.base64url(Data(SHA256.hash(data: Data(verifier.utf8))))
        var components = URLComponents(string: document["authorization_endpoint"] as! String)!
        components.queryItems = [
            URLQueryItem(name: "client_id", value: clientId),
            URLQueryItem(name: "redirect_uri", value: redirectURI.absoluteString),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "scope", value: scopes.joined(separator: " ")),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ] + (audience.map { [URLQueryItem(name: "resource", value: $0)] } ?? []) + (prompt.map { [URLQueryItem(name: "prompt", value: $0)] } ?? []) + (loginHint.map { [URLQueryItem(name: "login_hint", value: $0)] } ?? [])
        guard let callback = try await presenter.authenticate(url: components.url!, callbackScheme: redirectURI.scheme ?? "") else {
            throw OxigenError("cancelled", "Sign-in was cancelled.")
        }
        guard callback.absoluteString.hasPrefix(redirectURI.absoluteString) else { throw OxigenError("invalid_state", "The browser returned to an unexpected address.") }
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }
        guard let returned = value("state"), returned.utf8.count == state.utf8.count, zip(returned.utf8, state.utf8).reduce(0, { $0 | ($1.0 ^ $1.1) }) == 0 else {
            throw OxigenError("invalid_state", "The sign-in response does not belong to this request.")
        }
        if let iss = value("iss"), iss.trimmingCharacters(in: CharacterSet(charactersIn: "/")) != issuer { throw OxigenError("issuer_mismatch", "The response came from another issuer (RFC 9207).") }
        if let error = value("error") { throw OxigenError(error == "access_denied" ? "cancelled" : "authorization_error", value("error_description") ?? error) }
        guard let code = value("code") else { throw OxigenError("authorization_error", "The response has no authorization code.") }
        let tokens = try await tokenRequest(["grant_type": "authorization_code", "code": code, "redirect_uri": redirectURI.absoluteString, "code_verifier": verifier])
        guard let idToken = tokens["id_token"] as? String else { throw OxigenError("invalid_id_token", "No ID token was returned.") }
        return try save(tokens, claims: try await verifyIdToken(idToken, nonce: nonce))
    }

    public func currentSession() throws -> Session? {
        guard let data = try store.read(storageKey) else { return nil }
        return try? JSONDecoder().decode(Session.self, from: data)
    }

    /// A current access token; refreshed when it expires within a minute. Throws login_required when sign-in is needed.
    public func accessToken() async throws -> String {
        guard let session = try currentSession() else { throw OxigenError("login_required", "Sign in first.") }
        if session.expiresAt.timeIntervalSinceNow > 60 { return session.accessToken }
        return try await refresh().accessToken
    }

    /// Rotate the refresh token (concurrent callers share one request).
    public func refresh() async throws -> Session {
        if let refreshing { return try await refreshing.value }
        let task = Task { () throws -> Session in
            guard let session = try currentSession(), let refreshToken = session.refreshToken else { throw OxigenError("login_required", "Sign in again.") }
            do {
                let tokens = try await tokenRequest(["grant_type": "refresh_token", "refresh_token": refreshToken])
                let claims = try await (tokens["id_token"] as? String).asyncMap { try await self.verifyIdToken($0, nonce: nil) } ?? [:]
                return try save(tokens, claims: claims, previous: session)
            } catch let error as OxigenError where error.code == "login_required" {
                try? store.delete(storageKey)
                throw error
            }
        }
        refreshing = task
        defer { refreshing = nil }
        return try await task.value
    }

    /// Revoke the refresh token and forget the session.
    public func signOut() async throws {
        let session = try currentSession()
        try store.delete(storageKey)
        guard let refreshToken = session?.refreshToken, let endpoint = (try await discovery())["revocation_endpoint"] as? String, let url = URL(string: endpoint) else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var components = URLComponents()
        components.queryItems = [URLQueryItem(name: "token", value: refreshToken), URLQueryItem(name: "token_type_hint", value: "refresh_token"), URLQueryItem(name: "client_id", value: clientId)]
        request.httpBody = components.percentEncodedQuery?.data(using: .utf8)
        _ = try? await json(request)
    }
}

private extension Optional {
    func asyncMap<T>(_ transform: (Wrapped) async throws -> T) async rethrows -> T? {
        switch self {
        case .some(let value): return try await transform(value)
        case .none: return nil
        }
    }
}
