package ca.oxigen.auth

import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.RSAPublicKeySpec
import java.util.Base64
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Oxigen Auth for Android and Kotlin apps (SDK-005).
 *
 * Native (public) clients sign in through the system browser (Custom Tabs on Android) with the
 * authorization code flow and PKCE (RFC 8252). The app supplies two adapters:
 * - [AuthSessionLauncher]: opens the browser and resumes with the redirect URI it received.
 * - [SessionStore]: secure storage (EncryptedSharedPreferences or a Keystore-backed store).
 * Access tokens are refreshed with rotating refresh tokens; ID tokens are verified (RS256 with the
 * issuer's keys, issuer, audience, nonce, expiry).
 */
class OxigenException(val code: String, message: String, val status: Int? = null) : Exception(message)

data class Session(
    val accessToken: String,
    val refreshToken: String?,
    val idToken: String?,
    val expiresAtEpochSeconds: Long,
    val subject: String,
    val email: String?,
) {
    fun encode(): String = Json.stringify(
        mapOf("accessToken" to accessToken, "refreshToken" to refreshToken, "idToken" to idToken, "expiresAt" to expiresAtEpochSeconds, "subject" to subject, "email" to email),
    )

    companion object {
        fun decode(text: String): Session? = runCatching {
            val map = Json.objectOf(text)
            Session(map["accessToken"] as String, map["refreshToken"] as String?, map["idToken"] as String?, (map["expiresAt"] as Number).toLong(), map["subject"] as String, map["email"] as String?)
        }.getOrNull()
    }
}

/** Opens the system browser and returns the callback URI (null when the person cancels). */
/**
 * One HTTP exchange with the issuer. The default uses [HttpURLConnection], which exists on Android
 * and every JVM (java.net.http does not exist on Android). Redirects are never followed.
 */
fun interface HttpTransport {
    /** Returns the status code and the response body. [body] is a form-encoded POST body, or null for GET. */
    fun send(url: String, headers: Map<String, String>, body: String?): Pair<Int, String>
}

class UrlConnectionTransport(private val timeoutMillis: Int = 10_000) : HttpTransport {
    override fun send(url: String, headers: Map<String, String>, body: String?): Pair<Int, String> {
        val connection = URI(url).toURL().openConnection() as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = timeoutMillis
            connection.readTimeout = timeoutMillis
            connection.useCaches = false
            headers.forEach { (name, value) -> connection.setRequestProperty(name, value) }
            if (body != null) {
                connection.requestMethod = "POST"
                connection.doOutput = true
                connection.outputStream.use { it.write(body.toByteArray(UTF_8)) }
            }
            val status = connection.responseCode
            val stream = if (status >= 400) connection.errorStream else connection.inputStream
            return status to (stream?.use { String(it.readBytes(), UTF_8) } ?: "")
        } finally {
            connection.disconnect()
        }
    }
}

fun interface AuthSessionLauncher {
    suspend fun authenticate(url: String, redirectUri: String): String?
}

/** Secure storage for the session. */
interface SessionStore {
    fun read(key: String): String?
    fun write(key: String, value: String)
    fun delete(key: String)
}

class MemoryStore : SessionStore {
    private val items = HashMap<String, String>()
    override fun read(key: String) = items[key]
    override fun write(key: String, value: String) { items[key] = value }
    override fun delete(key: String) { items.remove(key) }
    val size get() = items.size
}

class OxigenClient(
    issuer: String,
    val clientId: String,
    val redirectUri: String,
    private val launcher: AuthSessionLauncher,
    private val store: SessionStore,
    val scopes: List<String> = listOf("openid", "profile", "email", "offline_access"),
    /** Your registered API identifier; access tokens are then issued for that API (RFC 8707 `resource`). */
    val audience: String? = null,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val http: HttpTransport = UrlConnectionTransport(),
) {
    val issuer: String
    private var metadata: Map<String, Any?>? = null
    private val refreshLock = Mutex()
    private val storageKey get() = "oxigen.session.$issuer.$clientId"

    init {
        val uri = runCatching { URI(issuer) }.getOrNull() ?: throw OxigenException("configuration_error", "issuer must be an https URL.")
        val local = uri.host == "localhost" || uri.host == "127.0.0.1" || (uri.host ?: "").endsWith(".localhost")
        if (!(uri.scheme == "https" || (local && uri.scheme == "http")) || uri.query != null || uri.fragment != null)
            throw OxigenException("configuration_error", "issuer must be an https URL.")
        if (redirectUri.startsWith("http:")) throw OxigenException("configuration_error", "redirectUri must use a private-use scheme or https.")
        this.issuer = issuer.trimEnd('/')
    }

    private suspend fun send(url: String, body: String? = null): Pair<Int, Map<String, Any?>> = withContext(dispatcher) {
        val headers = mapOf("Accept" to "application/json") +
            (if (body != null) mapOf("Content-Type" to "application/x-www-form-urlencoded") else emptyMap())
        val (status, text) = try {
            http.send(url, headers, body)
        } catch (error: Exception) {
            throw OxigenException("network_error", "Oxigen could not be reached.")
        }
        status to (runCatching { Json.objectOf(text) }.getOrNull() ?: emptyMap())
    }

    private suspend fun discovery(): Map<String, Any?> {
        metadata?.let { return it }
        val (status, document) = send("$issuer/.well-known/openid-configuration")
        if (status != 200 || document["authorization_endpoint"] !is String || document["token_endpoint"] !is String)
            throw OxigenException("discovery_failed", "The issuer metadata could not be loaded.")
        if ((document["issuer"] as? String)?.trimEnd('/') != issuer) throw OxigenException("issuer_mismatch", "The metadata names a different issuer.")
        metadata = document
        return document
    }

    private fun form(values: Map<String, String>) = values.entries.joinToString("&") { "${URLEncoder.encode(it.key, "UTF-8")}=${URLEncoder.encode(it.value, "UTF-8")}" }

    private suspend fun post(endpoint: String, values: Map<String, String>) = send(endpoint, form(values + ("client_id" to clientId)))

    private suspend fun token(values: Map<String, String>): Map<String, Any?> {
        val (status, body) = post(discovery()["token_endpoint"] as String, values)
        if (status != 200 || body["access_token"] !is String) {
            val error = body["error"] as? String
            throw OxigenException(if (error == "invalid_grant") "login_required" else "token_error", (body["error_description"] as? String) ?: error ?: "The token request failed.", status)
        }
        return body
    }

    private fun b64(segment: String): ByteArray = Base64.getUrlDecoder().decode(segment.trimEnd('='))
    private fun random(): String = ByteArray(32).also { SecureRandom().nextBytes(it) }.let { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }

    private suspend fun verifyIdToken(token: String, nonce: String?): Map<String, Any?> {
        val parts = token.split(".")
        if (parts.size != 3) throw OxigenException("invalid_id_token", "The ID token is malformed.")
        val header = runCatching { Json.objectOf(String(b64(parts[0]), UTF_8)) }.getOrNull() ?: throw OxigenException("invalid_id_token", "The ID token is malformed.")
        val claims = runCatching { Json.objectOf(String(b64(parts[1]), UTF_8)) }.getOrNull() ?: throw OxigenException("invalid_id_token", "The ID token is malformed.")
        if (header["alg"] != "RS256") throw OxigenException("invalid_id_token", "Only RS256 ID tokens are accepted.")
        val (_, document) = send(discovery()["jwks_uri"] as String)
        @Suppress("UNCHECKED_CAST")
        val jwk = (document["keys"] as? List<Map<String, Any?>>)?.firstOrNull { it["kid"] == header["kid"] && it["kty"] == "RSA" }
            ?: throw OxigenException("invalid_id_token", "The ID token was signed with an unknown key.")
        val key = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(BigInteger(1, b64(jwk["n"] as String)), BigInteger(1, b64(jwk["e"] as String))))
        val valid = Signature.getInstance("SHA256withRSA").run {
            initVerify(key)
            update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
            runCatching { verify(b64(parts[2])) }.getOrDefault(false)
        }
        if (!valid) throw OxigenException("invalid_id_token", "The ID token signature is not valid.")
        val audiences = (claims["aud"] as? List<*>) ?: listOf(claims["aud"])
        if (claims["iss"] != issuer) throw OxigenException("invalid_id_token", "The ID token was issued by another issuer.")
        if (clientId !in audiences) throw OxigenException("invalid_id_token", "The ID token is for another application.")
        val exp = (claims["exp"] as? Number)?.toLong() ?: 0
        if (exp + 5 < System.currentTimeMillis() / 1000) throw OxigenException("invalid_id_token", "The ID token has expired.")
        if (nonce != null && !MessageDigest.isEqual((claims["nonce"] as? String ?: "").toByteArray(), nonce.toByteArray()))
            throw OxigenException("invalid_id_token", "The ID token nonce does not match.")
        return claims
    }

    private fun save(tokens: Map<String, Any?>, claims: Map<String, Any?>, previous: Session? = null): Session {
        val session = Session(
            accessToken = tokens["access_token"] as String,
            refreshToken = tokens["refresh_token"] as? String ?: previous?.refreshToken,
            idToken = tokens["id_token"] as? String ?: previous?.idToken,
            expiresAtEpochSeconds = System.currentTimeMillis() / 1000 + ((tokens["expires_in"] as? Number)?.toLong() ?: 300),
            subject = claims["sub"] as? String ?: previous?.subject ?: "",
            email = claims["email"] as? String ?: previous?.email,
        )
        store.write(storageKey, session.encode())
        return session
    }

    /** Sign in through the system browser. */
    suspend fun signIn(prompt: String? = null, loginHint: String? = null): Session {
        val document = discovery()
        val state = random()
        val nonce = random()
        val verifier = random()
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
        val query = linkedMapOf(
            "client_id" to clientId, "redirect_uri" to redirectUri, "response_type" to "code", "scope" to scopes.joinToString(" "),
            "state" to state, "nonce" to nonce, "code_challenge" to challenge, "code_challenge_method" to "S256",
        ).apply {
            audience?.let { put("resource", it) }
            prompt?.let { put("prompt", it) }
            loginHint?.let { put("login_hint", it) }
        }
        val callback = launcher.authenticate("${document["authorization_endpoint"]}?${form(query)}", redirectUri)
            ?: throw OxigenException("cancelled", "Sign-in was cancelled.")
        if (!callback.startsWith(redirectUri)) throw OxigenException("invalid_state", "The browser returned to an unexpected address.")
        val params = callback.substringAfter('?', "").split("&").filter { it.contains('=') }
            .associate { URLDecoder.decode(it.substringBefore('='), "UTF-8") to URLDecoder.decode(it.substringAfter('='), "UTF-8") }
        if (!MessageDigest.isEqual((params["state"] ?: "").toByteArray(), state.toByteArray())) throw OxigenException("invalid_state", "The sign-in response does not belong to this request.")
        params["iss"]?.let { if (it.trimEnd('/') != issuer) throw OxigenException("issuer_mismatch", "The response came from another issuer (RFC 9207).") }
        params["error"]?.let { throw OxigenException(if (it == "access_denied") "cancelled" else "authorization_error", params["error_description"] ?: it) }
        val code = params["code"] ?: throw OxigenException("authorization_error", "The response has no authorization code.")
        val tokens = token(mapOf("grant_type" to "authorization_code", "code" to code, "redirect_uri" to redirectUri, "code_verifier" to verifier))
        val idToken = tokens["id_token"] as? String ?: throw OxigenException("invalid_id_token", "No ID token was returned.")
        return save(tokens, verifyIdToken(idToken, nonce))
    }

    fun currentSession(): Session? = store.read(storageKey)?.let { Session.decode(it) }

    /** A current access token, refreshed when it expires within a minute. */
    suspend fun accessToken(): String {
        val session = currentSession() ?: throw OxigenException("login_required", "Sign in first.")
        if (session.expiresAtEpochSeconds - 60 > System.currentTimeMillis() / 1000) return session.accessToken
        return refresh().accessToken
    }

    /** Rotate the refresh token; concurrent callers wait for one request. */
    suspend fun refresh(): Session = refreshLock.withLock {
        val session = currentSession()
        // Another caller refreshed while this one waited.
        if (session != null && session.expiresAtEpochSeconds - 60 > System.currentTimeMillis() / 1000) return@withLock session
        val refreshToken = session?.refreshToken ?: throw OxigenException("login_required", "Sign in again.")
        try {
            val tokens = token(mapOf("grant_type" to "refresh_token", "refresh_token" to refreshToken))
            val claims = (tokens["id_token"] as? String)?.let { verifyIdToken(it, null) } ?: emptyMap()
            save(tokens, claims, session)
        } catch (error: OxigenException) {
            if (error.code == "login_required") store.delete(storageKey)
            throw error
        }
    }

    /** Revoke the refresh token and forget the session. */
    suspend fun signOut() {
        val session = currentSession()
        store.delete(storageKey)
        val endpoint = discovery()["revocation_endpoint"] as? String ?: return
        session?.refreshToken?.let { runCatching { post(endpoint, mapOf("token" to it, "token_type_hint" to "refresh_token")) } }
    }
}

/** Minimal JSON codec so the core has no dependencies beyond kotlinx-coroutines. */
internal object Json {
    @Suppress("UNCHECKED_CAST")
    fun objectOf(text: String): Map<String, Any?> = Parser(text).run { val value = parse(); value as Map<String, Any?> }

    fun stringify(value: Any?): String = when (value) {
        null -> "null"
        is String -> buildString {
            append('"')
            value.forEach { c -> if (c == '"' || c == '\\') append('\\').append(c) else if (c < ' ') append("\\u%04x".format(c.code)) else append(c) }
            append('"')
        }
        is Map<*, *> -> value.entries.joinToString(",", "{", "}") { "${stringify(it.key.toString())}:${stringify(it.value)}" }
        is Iterable<*> -> value.joinToString(",", "[", "]") { stringify(it) }
        else -> value.toString()
    }

    private class Parser(private val text: String) {
        private var index = 0
        fun parse(): Any? { space(); val value = value(); space(); require(index == text.length) { "Trailing data" }; return value }
        private fun space() { while (index < text.length && text[index].isWhitespace()) index++ }
        private fun value(): Any? = when (text[index]) {
            '{' -> obj()
            '[' -> arr()
            '"' -> str()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", null)
            else -> num()
        }
        private fun literal(word: String, result: Any?): Any? { require(text.startsWith(word, index)); index += word.length; return result }
        private fun obj(): Map<String, Any?> {
            val map = LinkedHashMap<String, Any?>(); index++; space()
            if (text[index] == '}') { index++; return map }
            while (true) {
                space(); val key = str(); space(); require(text[index++] == ':'); space(); map[key] = value(); space()
                when (text[index++]) { '}' -> return map; ',' -> continue; else -> error("Expected ,") }
            }
        }
        private fun arr(): List<Any?> {
            val list = ArrayList<Any?>(); index++; space()
            if (text[index] == ']') { index++; return list }
            while (true) {
                space(); list.add(value()); space()
                when (text[index++]) { ']' -> return list; ',' -> continue; else -> error("Expected ,") }
            }
        }
        private fun str(): String {
            require(text[index++] == '"')
            val out = StringBuilder()
            while (true) {
                val c = text[index++]
                if (c == '"') return out.toString()
                if (c != '\\') { out.append(c); continue }
                when (val e = text[index++]) {
                    'n' -> out.append('\n'); 't' -> out.append('\t'); 'r' -> out.append('\r'); 'b' -> out.append('\b'); 'f' -> out.append('\u000c')
                    'u' -> { out.append(text.substring(index, index + 4).toInt(16).toChar()); index += 4 }
                    else -> out.append(e)
                }
            }
        }
        private fun num(): Number {
            val start = index
            while (index < text.length && text[index] in "+-0123456789.eE") index++
            val raw = text.substring(start, index)
            return if (raw.any { it in ".eE" }) raw.toDouble() else raw.toLong()
        }
    }
}
