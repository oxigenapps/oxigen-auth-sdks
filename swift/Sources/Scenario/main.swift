// Mobile SDK conformance scenario (run by tests/security/mobile-sdks.test.ts against a mock issuer).
import Foundation
import OxigenAuth

struct MockBrowser: AuthSessionPresenter {
    let issuer: String
    var tamper: ((String) -> String)? = nil
    var cancel = false
    func authenticate(url: URL, callbackScheme: String) async throws -> URL? {
        if cancel { return nil }
        let step = URL(string: url.absoluteString.replacingOccurrences(of: "\(issuer)/auth?", with: "\(issuer)/test/authorize?"))!
        let (data, _) = try await URLSession.shared.data(from: step)
        let callback = (try JSONSerialization.jsonObject(with: data) as! [String: String])["callback"]!
        return URL(string: tamper?(callback) ?? callback)
    }
}

func code(_ work: () async throws -> Void) async -> String {
    do {
        try await work()
        return "no error"
    } catch let error as OxigenError {
        return error.code
    } catch {
        return "\(error)"
    }
}

let issuer = ProcessInfo.processInfo.environment["OXIGEN_TEST_ISSUER"]!
let redirect = URL(string: "ca.oxigen.sample:/oauth/callback")!
let store = MemoryStore()
let client = try OxigenClient(issuer: issuer, clientId: "oxa_sdk_mobile", redirectURI: redirect, store: store, presenter: MockBrowser(issuer: issuer))
var result: [String: Any] = [:]
let session = try await client.signIn()
result["loginSub"] = session.subject
result["loginEmail"] = session.email ?? ""
result["reused"] = try await client.accessToken() == session.accessToken
// Force expiry: the refresh token rotates.
var expired = session
expired.expiresAt = Date(timeIntervalSince1970: 0)
try store.write("oxigen.session.\(issuer).oxa_sdk_mobile", try JSONEncoder().encode(expired))
_ = try await client.accessToken()
let rotated = try client.currentSession()!
result["rotated"] = rotated.refreshToken != session.refreshToken
// A reused refresh token requires sign-in again.
var reused = rotated
reused.refreshToken = session.refreshToken
reused.expiresAt = Date(timeIntervalSince1970: 0)
try store.write("oxigen.session.\(issuer).oxa_sdk_mobile", try JSONEncoder().encode(reused))
result["reuseRejected"] = await code { _ = try await client.accessToken() }
let tampered = try OxigenClient(issuer: issuer, clientId: "oxa_sdk_mobile", redirectURI: redirect, store: MemoryStore(), presenter: MockBrowser(issuer: issuer, tamper: { $0.replacingOccurrences(of: "state=", with: "state=forged") }))
result["badState"] = await code { _ = try await tampered.signIn() }
let cancelled = try OxigenClient(issuer: issuer, clientId: "oxa_sdk_mobile", redirectURI: redirect, store: MemoryStore(), presenter: MockBrowser(issuer: issuer, cancel: true))
result["cancelled"] = await code { _ = try await cancelled.signIn() }
_ = try await client.signIn()
try await client.signOut()
result["signedOut"] = try client.currentSession() == nil && store.count == 0
let data = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
print(String(data: data, encoding: .utf8)!)
