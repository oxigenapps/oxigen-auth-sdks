package ca.oxigen.auth;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/** SDK conformance scenario (run by tests/security/server-sdks.test.ts against a mock issuer). */
public final class Scenario {
  private static Object codeOf(Supplier<Object> call) {
    try {
      call.get();
      return "no error";
    } catch (OxigenException error) {
      return "api_error".equals(error.code()) ? error.error() : error.code();
    }
  }

  @SuppressWarnings("unchecked")
  public static void main(String[] args) throws Exception {
    Map<String, String> env = System.getenv();
    String issuer = env.get("OXIGEN_TEST_ISSUER");
    Oxigen client = Oxigen.builder().issuer(issuer).clientId("oxa_sdk_client").clientSecret("oxs_sdk_secret").apiKey(env.get("OXIGEN_TEST_API_KEY")).audience("https://api.example.test/orders").build();
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("metadataIssuer", issuer.equals(client.metadata().get("issuer")));
    String token = (String) client.clientCredentials("https://api.example.test/orders", List.of("orders:read")).get("access_token");
    result.put("clientCredentialsSub", client.verifyAccessToken(token, null, List.of("orders:read")).get("sub"));
    result.put("forged", codeOf(() -> client.verifyAccessToken(env.get("OXIGEN_TEST_FORGED"), null, null)));
    result.put("otherAudience", codeOf(() -> client.verifyAccessToken(env.get("OXIGEN_TEST_OTHER_AUDIENCE"), null, null)));
    result.put("expired", codeOf(() -> client.verifyAccessToken(env.get("OXIGEN_TEST_EXPIRED"), null, null)));
    result.put("missingScope", codeOf(() -> client.verifyAccessToken(token, null, List.of("orders:write"))));

    Map.Entry<String, Oxigen.LoginTransaction> start = client.authorizationUrl("https://app.example.test/callback", null);
    HttpResponse<String> step = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(start.getKey().replace("/auth?", "/test/authorize?"))).build(), HttpResponse.BodyHandlers.ofString());
    String callback = (String) Json.object(step.body()).get("callback");
    Oxigen.LoginTransaction transaction = start.getValue();
    result.put("badState", codeOf(() -> client.handleCallback(callback.replace(transaction.state(), "forged-state"), transaction)));
    Map<String, Object> login = client.handleCallback(callback, transaction);
    Map<String, Object> claims = (Map<String, Object>) login.get("claims");
    result.put("loginSub", claims.get("sub"));
    result.put("loginEmail", claims.get("email"));
    result.put("refreshed", client.refresh((String) login.get("refresh_token")).get("access_token") != null);
    client.revoke((String) login.get("access_token"), "access_token");
    result.put("revoked", true);

    Map<String, Object> created = client.users.create("grace@example.test", "Grace", null);
    String id = (String) created.get("id");
    result.put("userCreated", created.get("status"));
    Map<String, Object> found = client.users.findByEmail("grace@example.test");
    result.put("userFound", found != null && id.equals(found.get("id")));
    result.put("userSuspended", client.users.suspend(id).get("status"));
    result.put("duplicate", codeOf(() -> client.users.create("grace@example.test", null, null)));
    result.put("userDeleted", Boolean.TRUE.equals(client.users.delete(id).get("deleted")));
    Oxigen bad = Oxigen.builder().issuer(issuer).apiKey("oxk_" + "b2".repeat(12) + "_" + "Z".repeat(43)).build();
    try {
      bad.users.list(null, null, null, null);
      result.put("unauthorized", 0);
    } catch (OxigenException error) {
      result.put("unauthorized", error.status());
    }
    System.out.println(Json.stringify(result));
  }
}
