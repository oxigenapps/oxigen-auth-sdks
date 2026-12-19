// Mobile SDK conformance scenario (run by tests/security/mobile-sdks.test.ts against a mock issuer).
import ca.oxigen.auth.AuthSessionLauncher
import ca.oxigen.auth.MemoryStore
import ca.oxigen.auth.OxigenClient
import ca.oxigen.auth.OxigenException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking

fun browser(issuer: String, tamper: (String) -> String = { it }, cancel: Boolean = false) = AuthSessionLauncher { url, _ ->
    if (cancel) return@AuthSessionLauncher null
    val step = url.replace("$issuer/auth?", "$issuer/test/authorize?")
    val body = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI(step)).build(), HttpResponse.BodyHandlers.ofString()).body()
    tamper(Regex("\"callback\":\"([^\"]+)\"").find(body)!!.groupValues[1])
}

suspend fun code(block: suspend () -> Unit): String = try {
    block(); "no error"
} catch (error: OxigenException) {
    error.code
}

fun main() = runBlocking {
    val issuer = System.getenv("OXIGEN_TEST_ISSUER")
    val redirect = "ca.oxigen.sample:/oauth/callback"
    val store = MemoryStore()
    val client = OxigenClient(issuer, "oxa_sdk_mobile", redirect, browser(issuer), store)
    val result = linkedMapOf<String, Any?>()
    val session = client.signIn()
    result["loginSub"] = session.subject
    result["loginEmail"] = session.email
    result["reused"] = client.accessToken() == session.accessToken
    val key = "oxigen.session.$issuer.oxa_sdk_mobile"
    store.write(key, session.copy(expiresAtEpochSeconds = 0).encode())
    // Concurrent callers share one refresh.
    val tokens = (1..2).map { async { client.accessToken() } }.awaitAll()
    val rotated = client.currentSession()!!
    result["rotated"] = rotated.refreshToken != session.refreshToken && tokens.distinct().size == 1
    store.write(key, rotated.copy(refreshToken = session.refreshToken, expiresAtEpochSeconds = 0).encode())
    result["reuseRejected"] = code { client.accessToken() }
    result["badState"] = code { OxigenClient(issuer, "oxa_sdk_mobile", redirect, browser(issuer, { it.replace("state=", "state=forged") }), MemoryStore()).signIn() }
    result["cancelled"] = code { OxigenClient(issuer, "oxa_sdk_mobile", redirect, browser(issuer, cancel = true), MemoryStore()).signIn() }
    client.signIn()
    client.signOut()
    result["signedOut"] = client.currentSession() == null && store.size == 0
    println(result.entries.joinToString(",", "{", "}") { (k, v) -> "\"$k\":" + if (v is String) "\"$v\"" else v.toString() })
}
