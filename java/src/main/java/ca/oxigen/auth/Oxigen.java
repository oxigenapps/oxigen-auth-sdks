package ca.oxigen.auth;

import java.math.BigInteger;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;

/**
 * Oxigen Auth for Java servers (SDK-006). JDK only:
 * authorization code flow with PKCE, state, nonce and RFC 9207 checks; ID token and RFC 9068
 * access token validation (RS256, ES256); refresh, revocation and client credentials; and the
 * users management API with an application API key.
 */
public final class Oxigen {
  public static final class Builder {
    private String issuer, clientId, clientSecret, apiKey, audience;
    private Duration timeout = Duration.ofSeconds(10);
    private long clockToleranceSeconds = 5;

    public Builder issuer(String value) { issuer = value; return this; }
    public Builder clientId(String value) { clientId = value; return this; }
    public Builder clientSecret(String value) { clientSecret = value; return this; }
    public Builder apiKey(String value) { apiKey = value; return this; }
    public Builder audience(String value) { audience = value; return this; }
    public Builder timeout(Duration value) { timeout = value; return this; }
    public Builder clockToleranceSeconds(long value) { clockToleranceSeconds = value; return this; }
    public Oxigen build() { return new Oxigen(this); }
  }

  /** Keep this server-side between the redirect and the callback. */
  public record LoginTransaction(String state, String nonce, String codeVerifier, String redirectUri, long createdAt) {}

  public static Builder builder() { return new Builder(); }

  private static final SecureRandom RANDOM = new SecureRandom();
  private final String issuer, clientId, clientSecret, apiKey, audience;
  private final long clockTolerance;
  private final Duration timeout;
  private final HttpClient http;
  private volatile Map<String, Object> metadata;
  private volatile Map<String, PublicKey> keys = new HashMap<>();
  private volatile long keysLoadedAt;
  public final Users users;

  private Oxigen(Builder builder) {
    URI uri;
    try {
      uri = URI.create(builder.issuer);
    } catch (RuntimeException error) {
      throw new OxigenException("configuration_error", "issuer must be an https URL.");
    }
    boolean local = "localhost".equals(uri.getHost()) || "127.0.0.1".equals(uri.getHost());
    if (!("https".equals(uri.getScheme()) || (local && "http".equals(uri.getScheme()))) || uri.getQuery() != null || uri.getFragment() != null)
      throw new OxigenException("configuration_error", "issuer must be an https URL.");
    if (builder.apiKey != null && !builder.apiKey.matches("oxk_[0-9a-f]{24}_[A-Za-z0-9_-]{43}"))
      throw new OxigenException("configuration_error", "apiKey is not an Oxigen API key.");
    if (builder.clockToleranceSeconds < 0 || builder.clockToleranceSeconds > 300)
      throw new OxigenException("configuration_error", "clockTolerance must be from 0 to 300 seconds.");
    issuer = builder.issuer.replaceAll("/+$", "");
    clientId = builder.clientId;
    clientSecret = builder.clientSecret;
    apiKey = builder.apiKey;
    audience = builder.audience;
    clockTolerance = builder.clockToleranceSeconds;
    timeout = builder.timeout;
    http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout).build();
    users = new Users(this);
  }

  public String issuer() { return issuer; }

  // ------------------------------------------------------------------ HTTP

  record Response(int status, Map<String, Object> body) {}

  Response send(String method, String url, Map<String, String> headers, String body) {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).timeout(timeout).header("Accept", "application/json");
    headers.forEach(request::header);
    request.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
    HttpResponse<String> response;
    try {
      response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    } catch (Exception error) {
      if (error instanceof InterruptedException) Thread.currentThread().interrupt();
      throw new OxigenException("network_error", "Oxigen could not be reached.");
    }
    Map<String, Object> parsed;
    try {
      parsed = response.body().isBlank() ? new HashMap<>() : Json.object(response.body());
    } catch (RuntimeException error) {
      parsed = new HashMap<>();
    }
    return new Response(response.statusCode(), parsed);
  }

  public Map<String, Object> metadata() {
    Map<String, Object> current = metadata;
    if (current != null) return current;
    synchronized (this) {
      if (metadata == null) {
        Response response = send("GET", issuer + "/.well-known/openid-configuration", Map.of(), null);
        if (response.status() != 200 || response.body().get("token_endpoint") == null || response.body().get("jwks_uri") == null)
          throw new OxigenException("discovery_failed", "The issuer metadata could not be loaded.");
        if (!issuer.equals(String.valueOf(response.body().get("issuer")).replaceAll("/+$", "")))
          throw new OxigenException("issuer_mismatch", "The metadata names a different issuer.");
        metadata = response.body();
      }
      return metadata;
    }
  }

  private String endpoint(String name) {
    Object value = metadata().get(name);
    if (value == null) throw new OxigenException("discovery_failed", "The issuer has no " + name + ".");
    return value.toString();
  }

  @SuppressWarnings("unchecked")
  private synchronized PublicKey key(String kid) {
    long now = System.currentTimeMillis();
    if ((!keys.containsKey(kid) && now - keysLoadedAt > 30_000) || now - keysLoadedAt > 600_000 || keys.isEmpty()) {
      Response response = send("GET", endpoint("jwks_uri"), Map.of(), null);
      Object list = response.body().get("keys");
      if (response.status() != 200 || !(list instanceof List)) throw new OxigenException("discovery_failed", "The issuer keys could not be loaded.");
      Map<String, PublicKey> loaded = new HashMap<>();
      for (Object entry : (List<Object>) list) {
        Map<String, Object> jwk = (Map<String, Object>) entry;
        if (jwk.get("use") != null && !"sig".equals(jwk.get("use"))) continue;
        try {
          loaded.put(String.valueOf(jwk.get("kid")), publicKey(jwk));
        } catch (Exception ignored) {
          // Unsupported key types are skipped.
        }
      }
      keys = loaded;
      keysLoadedAt = now;
    }
    PublicKey key = keys.get(kid);
    if (key == null) throw new OxigenException("invalid_token", "The token was signed with an unknown key.");
    return key;
  }

  private static BigInteger unsigned(Object value) {
    return new BigInteger(1, Base64.getUrlDecoder().decode(String.valueOf(value)));
  }

  private static PublicKey publicKey(Map<String, Object> jwk) throws Exception {
    if ("RSA".equals(jwk.get("kty")))
      return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(unsigned(jwk.get("n")), unsigned(jwk.get("e"))));
    if ("EC".equals(jwk.get("kty")) && "P-256".equals(jwk.get("crv"))) {
      AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
      parameters.init(new ECGenParameterSpec("secp256r1"));
      ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
      return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(unsigned(jwk.get("x")), unsigned(jwk.get("y"))), spec));
    }
    throw new IllegalArgumentException("Unsupported key");
  }

  /** JOSE ES256 signatures are r||s; the JDK expects DER. */
  private static byte[] der(byte[] raw) {
    byte[] r = new BigInteger(1, java.util.Arrays.copyOfRange(raw, 0, 32)).toByteArray();
    byte[] s = new BigInteger(1, java.util.Arrays.copyOfRange(raw, 32, 64)).toByteArray();
    byte[] out = new byte[6 + r.length + s.length];
    out[0] = 0x30;
    out[1] = (byte) (4 + r.length + s.length);
    out[2] = 0x02;
    out[3] = (byte) r.length;
    System.arraycopy(r, 0, out, 4, r.length);
    out[4 + r.length] = 0x02;
    out[5 + r.length] = (byte) s.length;
    System.arraycopy(s, 0, out, 6 + r.length, s.length);
    return out;
  }

  // ------------------------------------------------------------------ tokens

  private Map<String, Object> verify(String token, String expectedAudience, String type) {
    String[] parts = token == null ? new String[0] : token.split("\\.");
    if (parts.length != 3) throw new OxigenException("invalid_token", "The token is malformed.");
    Map<String, Object> header, claims;
    byte[] signature;
    try {
      header = Json.object(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
      claims = Json.object(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
      signature = Base64.getUrlDecoder().decode(parts[2]);
    } catch (RuntimeException error) {
      throw new OxigenException("invalid_token", "The token is malformed.");
    }
    String alg = String.valueOf(header.get("alg"));
    if (!alg.equals("RS256") && !alg.equals("ES256")) throw new OxigenException("invalid_token", "Only RS256 and ES256 tokens are accepted.");
    if (type != null) {
      String typ = String.valueOf(header.get("typ")).toLowerCase();
      if (!typ.equals(type) && !typ.equals("application/" + type)) throw new OxigenException("invalid_token", "The token has the wrong type.");
    }
    PublicKey key = key(String.valueOf(header.get("kid")));
    boolean valid;
    try {
      Signature verifier = Signature.getInstance(alg.equals("RS256") ? "SHA256withRSA" : "SHA256withECDSA");
      verifier.initVerify(key);
      verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
      valid = verifier.verify(alg.equals("ES256") ? (signature.length == 64 ? der(signature) : new byte[0]) : signature);
    } catch (Exception error) {
      valid = false;
    }
    if (!valid) throw new OxigenException("invalid_token", "The token signature is not valid.");
    long now = System.currentTimeMillis() / 1000;
    if (!issuer.equals(claims.get("iss"))) throw new OxigenException("invalid_token", "The token was issued by another issuer.");
    if (!(claims.get("exp") instanceof Number exp) || exp.longValue() + clockTolerance < now) throw new OxigenException("invalid_token", "The token has expired.");
    if (claims.get("nbf") instanceof Number nbf && nbf.longValue() - clockTolerance > now) throw new OxigenException("invalid_token", "The token is not valid yet.");
    if (expectedAudience != null) {
      Object aud = claims.get("aud");
      boolean matches = aud instanceof List<?> list ? list.contains(expectedAudience) : expectedAudience.equals(aud);
      if (!matches) throw new OxigenException("invalid_token", "The token is for another audience.");
    }
    return claims;
  }

  /** Validate an RFC 9068 access token for your API; requiredScopes may be empty. */
  public Map<String, Object> verifyAccessToken(String token, String expectedAudience, List<String> requiredScopes) {
    String target = expectedAudience != null ? expectedAudience : audience;
    if (target == null) throw new OxigenException("configuration_error", "audience is required to validate access tokens.");
    Map<String, Object> claims = verify(token, target, "at+jwt");
    List<String> granted = List.of(String.valueOf(claims.getOrDefault("scope", "")).split(" "));
    List<String> missing = new ArrayList<>();
    for (String scope : requiredScopes == null ? List.<String>of() : requiredScopes) if (!granted.contains(scope)) missing.add(scope);
    if (!missing.isEmpty()) throw new OxigenException("insufficient_scope", "Missing scope: " + String.join(" ", missing) + ".");
    return claims;
  }

  private void requireClient() {
    if (clientId == null) throw new OxigenException("configuration_error", "clientId is required for this call.");
  }

  private static String form(Map<String, String> values) {
    StringJoiner joiner = new StringJoiner("&");
    values.forEach((key, value) -> joiner.add(URLEncoder.encode(key, StandardCharsets.UTF_8) + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8)));
    return joiner.toString();
  }

  private Map<String, String> clientHeaders(Map<String, String> parameters) {
    requireClient();
    Map<String, String> headers = new HashMap<>(Map.of("Content-Type", "application/x-www-form-urlencoded"));
    if (clientSecret != null) {
      String credentials = URLEncoder.encode(clientId, StandardCharsets.UTF_8) + ":" + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8);
      headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
    } else parameters.put("client_id", clientId);
    return headers;
  }

  private Map<String, Object> token(Map<String, String> parameters) {
    Map<String, String> values = new LinkedHashMap<>(parameters);
    Map<String, String> headers = clientHeaders(values);
    Response response = send("POST", endpoint("token_endpoint"), headers, form(values));
    if (response.status() != 200 || response.body().get("access_token") == null) {
      Object error = response.body().get("error");
      Object description = response.body().get("error_description");
      throw new OxigenException("token_error", String.valueOf(description != null ? description : error != null ? error : "The token request failed."), response.status(), error == null ? null : error.toString());
    }
    return response.body();
  }

  private static String random() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /** Returns the URL to redirect to; store the transaction until the callback. */
  public Map.Entry<String, LoginTransaction> authorizationUrl(String redirectUri, List<String> scopes) {
    requireClient();
    LoginTransaction transaction = new LoginTransaction(random(), random(), random(), redirectUri, System.currentTimeMillis());
    String challenge;
    try {
      challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(transaction.codeVerifier().getBytes(StandardCharsets.US_ASCII)));
    } catch (Exception error) {
      throw new IllegalStateException(error);
    }
    Map<String, String> query = new LinkedHashMap<>();
    query.put("client_id", clientId);
    query.put("redirect_uri", redirectUri);
    query.put("response_type", "code");
    query.put("scope", String.join(" ", scopes == null || scopes.isEmpty() ? List.of("openid", "profile", "email") : scopes));
    query.put("state", transaction.state());
    query.put("nonce", transaction.nonce());
    query.put("code_challenge", challenge);
    query.put("code_challenge_method", "S256");
    return Map.entry(endpoint("authorization_endpoint") + "?" + form(query), transaction);
  }

  private static boolean same(String a, String b) {
    return a != null && b != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  /** Exchange the code in the callback URL; the result holds the tokens and the verified ID token "claims". */
  public Map<String, Object> handleCallback(String callbackUrl, LoginTransaction transaction) {
    if (System.currentTimeMillis() - transaction.createdAt() > 600_000) throw new OxigenException("invalid_state", "The sign-in took too long; start again.");
    Map<String, String> params = new HashMap<>();
    String query = URI.create(callbackUrl).getRawQuery();
    if (query != null)
      for (String pair : query.split("&")) {
        int at = pair.indexOf('=');
        if (at > 0) params.put(URLDecoder.decode(pair.substring(0, at), StandardCharsets.UTF_8), URLDecoder.decode(pair.substring(at + 1), StandardCharsets.UTF_8));
      }
    if (!same(params.get("state"), transaction.state())) throw new OxigenException("invalid_state", "The sign-in response does not belong to this session.");
    if (params.containsKey("iss") && !issuer.equals(params.get("iss").replaceAll("/+$", ""))) throw new OxigenException("issuer_mismatch", "The response came from another issuer (RFC 9207).");
    if (params.containsKey("error")) throw new OxigenException("authorization_error", params.getOrDefault("error_description", params.get("error")), null, params.get("error"));
    if (params.get("code") == null) throw new OxigenException("authorization_error", "The response has no authorization code.");
    Map<String, Object> tokens = new LinkedHashMap<>(token(Map.of("grant_type", "authorization_code", "code", params.get("code"), "redirect_uri", transaction.redirectUri(), "code_verifier", transaction.codeVerifier())));
    Object idToken = tokens.get("id_token");
    if (idToken == null) throw new OxigenException("invalid_id_token", "No ID token was returned.");
    Map<String, Object> claims = verify(idToken.toString(), clientId, null);
    if (!same(String.valueOf(claims.get("nonce")), transaction.nonce())) throw new OxigenException("invalid_id_token", "The ID token nonce does not match.");
    tokens.put("claims", claims);
    return tokens;
  }

  public Map<String, Object> refresh(String refreshToken) {
    return token(Map.of("grant_type", "refresh_token", "refresh_token", refreshToken));
  }

  /** Machine-to-machine token for a registered API (its identifier is the resource). */
  public Map<String, Object> clientCredentials(String resource, List<String> scopes) {
    Map<String, String> parameters = new LinkedHashMap<>(Map.of("grant_type", "client_credentials", "resource", resource));
    if (scopes != null && !scopes.isEmpty()) parameters.put("scope", String.join(" ", scopes));
    return token(parameters);
  }

  public void revoke(String token, String hint) {
    Map<String, String> values = new LinkedHashMap<>(Map.of("token", token));
    if (hint != null) values.put("token_type_hint", hint);
    Map<String, String> headers = clientHeaders(values);
    Response response = send("POST", endpoint("revocation_endpoint"), headers, form(values));
    if (response.status() != 200) throw new OxigenException("token_error", "Revocation failed.", response.status(), (String) response.body().get("error"));
  }

  public String logoutUrl(String idTokenHint, String postLogoutRedirectUri) {
    Map<String, String> query = new LinkedHashMap<>(Map.of("id_token_hint", idTokenHint));
    if (postLogoutRedirectUri != null) query.put("post_logout_redirect_uri", postLogoutRedirectUri);
    return endpoint("end_session_endpoint") + "?" + form(query);
  }

  // ------------------------------------------------------------------ management API

  Map<String, Object> call(String method, String path, Map<String, Object> body) {
    if (apiKey == null) throw new OxigenException("configuration_error", "apiKey is required for the management API.");
    Map<String, String> headers = new HashMap<>(Map.of("Authorization", "Bearer " + apiKey));
    if (body != null) headers.put("Content-Type", "application/json");
    Response response = send(method, issuer + "/api/v1" + path, headers, body == null ? null : Json.stringify(body));
    if (response.status() >= 400) {
      Object error = response.body().get("error");
      String code = error instanceof String s ? s : "api_error";
      Object description = response.body().get("error_description");
      throw new OxigenException("api_error", description != null ? description.toString() : code, response.status(), code);
    }
    return response.body();
  }

  /** Workspace users through the management API. */
  public static final class Users {
    private final Oxigen client;

    Users(Oxigen client) { this.client = client; }

    private static String id(String value) {
      if (value == null || !value.matches("[0-9a-f-]{36}")) throw new OxigenException("configuration_error", "User IDs are UUIDs.");
      return value;
    }

    public Map<String, Object> list(String email, String status, Integer limit, String after) {
      Map<String, String> query = new LinkedHashMap<>();
      if (email != null) query.put("email", email);
      if (status != null) query.put("status", status);
      if (limit != null) query.put("limit", limit.toString());
      if (after != null) query.put("after", after);
      return client.call("GET", "/users" + (query.isEmpty() ? "" : "?" + form(query)), null);
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> findByEmail(String email) {
      List<Object> users = (List<Object>) list(email, null, 1, null).getOrDefault("users", List.of());
      return users.isEmpty() ? null : (Map<String, Object>) users.get(0);
    }

    public Map<String, Object> get(String userId) { return client.call("GET", "/users/" + id(userId), null); }

    public Map<String, Object> create(String email, String givenName, String familyName) {
      Map<String, Object> body = new LinkedHashMap<>(Map.of("email", email));
      if (givenName != null) body.put("given_name", givenName);
      if (familyName != null) body.put("family_name", familyName);
      return client.call("POST", "/users", body);
    }

    public Map<String, Object> update(String userId, Map<String, Object> changes) { return client.call("PATCH", "/users/" + id(userId), changes); }
    public Map<String, Object> suspend(String userId) { return client.call("POST", "/users/" + id(userId) + "/suspend", null); }
    public Map<String, Object> reactivate(String userId) { return client.call("POST", "/users/" + id(userId) + "/reactivate", null); }
    public Map<String, Object> delete(String userId) { return client.call("DELETE", "/users/" + id(userId), null); }
  }
}
