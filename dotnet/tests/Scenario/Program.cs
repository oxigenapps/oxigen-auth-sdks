// SDK conformance scenario (run by tests/security/server-sdks.test.ts against a mock issuer).
using System.Text.Json;
using System.Text.Json.Nodes;
using Oxigen.Auth;

var issuer = Environment.GetEnvironmentVariable("OXIGEN_TEST_ISSUER")!;
string Env(string name) => Environment.GetEnvironmentVariable(name)!;
var client = new OxigenClient(new OxigenOptions { Issuer = issuer, ClientId = "oxa_sdk_client", ClientSecret = "oxs_sdk_secret", ApiKey = Env("OXIGEN_TEST_API_KEY"), Audience = "https://api.example.test/orders" });
var result = new Dictionary<string, object?>();

async Task<string?> CodeOf(Func<Task> call)
{
    try
    {
        await call();
        return "no error";
    }
    catch (OxigenException error)
    {
        return error.Code == "api_error" ? error.Error : error.Code;
    }
}

result["metadataIssuer"] = (await client.MetadataAsync())["issuer"]!.GetValue<string>() == issuer;
var token = (await client.ClientCredentialsAsync("https://api.example.test/orders", ["orders:read"]))["access_token"]!.GetValue<string>();
result["clientCredentialsSub"] = (await client.VerifyAccessTokenAsync(token, requiredScopes: ["orders:read"]))["sub"]!.GetValue<string>();
result["forged"] = await CodeOf(() => client.VerifyAccessTokenAsync(Env("OXIGEN_TEST_FORGED")));
result["otherAudience"] = await CodeOf(() => client.VerifyAccessTokenAsync(Env("OXIGEN_TEST_OTHER_AUDIENCE")));
result["expired"] = await CodeOf(() => client.VerifyAccessTokenAsync(Env("OXIGEN_TEST_EXPIRED")));
result["missingScope"] = await CodeOf(() => client.VerifyAccessTokenAsync(token, requiredScopes: ["orders:write"]));

var (url, transaction) = await client.AuthorizationUrlAsync("https://app.example.test/callback");
using var plain = new HttpClient();
var callback = JsonNode.Parse(await plain.GetStringAsync(url.Replace("/auth?", "/test/authorize?")))!["callback"]!.GetValue<string>();
result["badState"] = await CodeOf(() => client.HandleCallbackAsync(callback.Replace(transaction.State, "forged-state"), transaction));
var login = await client.HandleCallbackAsync(callback, transaction);
result["loginSub"] = login["claims"]!["sub"]!.GetValue<string>();
result["loginEmail"] = login["claims"]!["email"]!.GetValue<string>();
result["refreshed"] = (await client.RefreshAsync(login["refresh_token"]!.GetValue<string>()))["access_token"] is not null;
await client.RevokeAsync(login["access_token"]!.GetValue<string>(), "access_token");
result["revoked"] = true;

var created = await client.Users.CreateAsync("grace@example.test", "Grace");
var id = created["id"]!.GetValue<string>();
result["userCreated"] = created["status"]!.GetValue<string>();
result["userFound"] = (await client.Users.FindByEmailAsync("grace@example.test"))?["id"]?.GetValue<string>() == id;
result["userSuspended"] = (await client.Users.SuspendAsync(id))["status"]!.GetValue<string>();
result["duplicate"] = await CodeOf(() => client.Users.CreateAsync("grace@example.test"));
result["userDeleted"] = (await client.Users.DeleteAsync(id))["deleted"]!.GetValue<bool>();
var bad = new OxigenClient(new OxigenOptions { Issuer = issuer, ApiKey = "oxk_" + string.Concat(Enumerable.Repeat("b2", 12)) + "_" + new string('Z', 43) });
try
{
    await bad.Users.ListAsync();
    result["unauthorized"] = 0;
}
catch (OxigenException error)
{
    result["unauthorized"] = error.Status;
}
Console.WriteLine(JsonSerializer.Serialize(result));
