using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Oxigen.Auth;

/// <summary>A failure with a stable machine-readable code, plus the HTTP status and API error when there was one.</summary>
public sealed class OxigenException(string code, string message, int? status = null, string? error = null) : Exception(message)
{
    public string Code { get; } = code;
    public int? Status { get; } = status;
    public string? Error { get; } = error;
}

public sealed record OxigenOptions
{
    public required string Issuer { get; init; }
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public string? ApiKey { get; init; }
    public string? Audience { get; init; }
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);
    public int ClockToleranceSeconds { get; init; } = 5;
    /// <summary>For tests or custom handlers; redirects are never followed.</summary>
    public HttpMessageHandler? Handler { get; init; }
}

/// <summary>Keep this server-side between the redirect and the callback.</summary>
public sealed record LoginTransaction(string State, string Nonce, string CodeVerifier, string RedirectUri, DateTimeOffset CreatedAt);

/// <summary>
/// Oxigen Auth for .NET servers (SDK-006): authorization code flow with PKCE, state, nonce and RFC 9207
/// checks; ID token and RFC 9068 access token validation (RS256, ES256); refresh, revocation, client
/// credentials; and the users management API with an application API key.
/// </summary>
public sealed class OxigenClient
{
    private readonly OxigenOptions options;
    private readonly HttpClient http;
    private readonly SemaphoreSlim gate = new(1, 1);
    private JsonObject? metadata;
    private Dictionary<string, AsymmetricAlgorithm> keys = new();
    private DateTimeOffset keysLoadedAt = DateTimeOffset.MinValue;

    public string Issuer { get; }
    public UsersApi Users { get; }

    public OxigenClient(OxigenOptions options)
    {
        if (!Uri.TryCreate(options.Issuer, UriKind.Absolute, out var uri)) throw new OxigenException("configuration_error", "Issuer must be an https URL.");
        var local = uri.Host is "localhost" or "127.0.0.1";
        if (!(uri.Scheme == "https" || (local && uri.Scheme == "http")) || uri.Query.Length > 0 || uri.Fragment.Length > 0)
            throw new OxigenException("configuration_error", "Issuer must be an https URL.");
        if (options.ApiKey is not null && !System.Text.RegularExpressions.Regex.IsMatch(options.ApiKey, "^oxk_[0-9a-f]{24}_[A-Za-z0-9_-]{43}$"))
            throw new OxigenException("configuration_error", "ApiKey is not an Oxigen API key.");
        if (options.ClockToleranceSeconds is < 0 or > 300) throw new OxigenException("configuration_error", "ClockToleranceSeconds must be from 0 to 300.");
        this.options = options;
        Issuer = options.Issuer.TrimEnd('/');
        http = new HttpClient(options.Handler ?? new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = options.Timeout };
        Users = new UsersApi(this);
    }

    // ------------------------------------------------------------------ HTTP

    internal async Task<(int Status, JsonObject Body)> SendAsync(HttpMethod method, string url, HttpContent? content = null, AuthenticationHeaderValue? authorization = null, CancellationToken cancellation = default)
    {
        using var request = new HttpRequestMessage(method, url) { Content = content };
        request.Headers.Accept.ParseAdd("application/json");
        if (authorization is not null) request.Headers.Authorization = authorization;
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException)
        {
            throw new OxigenException("network_error", "Oxigen could not be reached.");
        }
        using (response)
        {
            var text = await response.Content.ReadAsStringAsync(cancellation).ConfigureAwait(false);
            JsonObject body;
            try { body = string.IsNullOrWhiteSpace(text) ? new JsonObject() : JsonNode.Parse(text) as JsonObject ?? new JsonObject(); }
            catch (JsonException) { body = new JsonObject(); }
            return ((int)response.StatusCode, body);
        }
    }

    public async Task<JsonObject> MetadataAsync(CancellationToken cancellation = default)
    {
        if (metadata is not null) return metadata;
        await gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            if (metadata is null)
            {
                var (status, body) = await SendAsync(HttpMethod.Get, $"{Issuer}/.well-known/openid-configuration", cancellation: cancellation).ConfigureAwait(false);
                if (status != 200 || body["token_endpoint"] is null || body["jwks_uri"] is null) throw new OxigenException("discovery_failed", "The issuer metadata could not be loaded.");
                if (body["issuer"]?.GetValue<string>().TrimEnd('/') != Issuer) throw new OxigenException("issuer_mismatch", "The metadata names a different issuer.");
                metadata = body;
            }
            return metadata;
        }
        finally { gate.Release(); }
    }

    private async Task<string> EndpointAsync(string name, CancellationToken cancellation)
    {
        var value = (await MetadataAsync(cancellation).ConfigureAwait(false))[name]?.GetValue<string>();
        return value ?? throw new OxigenException("discovery_failed", $"The issuer has no {name}.");
    }

    private static byte[] Base64Url(string value)
    {
        var padded = value.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(padded + new string('=', (4 - padded.Length % 4) % 4));
    }

    private static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private async Task<AsymmetricAlgorithm> KeyAsync(string? kid, CancellationToken cancellation)
    {
        var now = DateTimeOffset.UtcNow;
        if ((kid is null || !keys.ContainsKey(kid)) && now - keysLoadedAt > TimeSpan.FromSeconds(30) || now - keysLoadedAt > TimeSpan.FromMinutes(10))
        {
            var (status, body) = await SendAsync(HttpMethod.Get, await EndpointAsync("jwks_uri", cancellation).ConfigureAwait(false), cancellation: cancellation).ConfigureAwait(false);
            if (status != 200 || body["keys"] is not JsonArray list) throw new OxigenException("discovery_failed", "The issuer keys could not be loaded.");
            var loaded = new Dictionary<string, AsymmetricAlgorithm>();
            foreach (var entry in list.OfType<JsonObject>())
            {
                if (entry["use"] is not null && entry["use"]!.GetValue<string>() != "sig") continue;
                var id = entry["kid"]?.GetValue<string>() ?? "";
                var kty = entry["kty"]?.GetValue<string>();
                if (kty == "RSA")
                    loaded[id] = RSA.Create(new RSAParameters { Modulus = Base64Url(entry["n"]!.GetValue<string>()), Exponent = Base64Url(entry["e"]!.GetValue<string>()) });
                else if (kty == "EC" && entry["crv"]?.GetValue<string>() == "P-256")
                    loaded[id] = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = Base64Url(entry["x"]!.GetValue<string>()), Y = Base64Url(entry["y"]!.GetValue<string>()) } });
            }
            keys = loaded;
            keysLoadedAt = now;
        }
        return kid is not null && keys.TryGetValue(kid, out var key) ? key : throw new OxigenException("invalid_token", "The token was signed with an unknown key.");
    }

    // ------------------------------------------------------------------ tokens

    private async Task<JsonObject> VerifyAsync(string token, string? audience, string? type, CancellationToken cancellation)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) throw new OxigenException("invalid_token", "The token is malformed.");
        JsonObject header, claims;
        byte[] signature;
        try
        {
            header = JsonNode.Parse(Base64Url(parts[0])) as JsonObject ?? throw new FormatException();
            claims = JsonNode.Parse(Base64Url(parts[1])) as JsonObject ?? throw new FormatException();
            signature = Base64Url(parts[2]);
        }
        catch (Exception error) when (error is FormatException or JsonException)
        {
            throw new OxigenException("invalid_token", "The token is malformed.");
        }
        var alg = header["alg"]?.GetValue<string>();
        if (alg is not ("RS256" or "ES256")) throw new OxigenException("invalid_token", "Only RS256 and ES256 tokens are accepted.");
        if (type is not null)
        {
            var typ = header["typ"]?.GetValue<string>()?.ToLowerInvariant();
            if (typ != type && typ != $"application/{type}") throw new OxigenException("invalid_token", "The token has the wrong type.");
        }
        var key = await KeyAsync(header["kid"]?.GetValue<string>(), cancellation).ConfigureAwait(false);
        var data = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        var valid = (alg, key) switch
        {
            ("RS256", RSA rsa) => rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            ("ES256", ECDsa ec) => signature.Length == 64 && ec.VerifyData(data, signature, HashAlgorithmName.SHA256),
            _ => false,
        };
        if (!valid) throw new OxigenException("invalid_token", "The token signature is not valid.");
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (claims["iss"]?.GetValue<string>() != Issuer) throw new OxigenException("invalid_token", "The token was issued by another issuer.");
        if (claims["exp"] is not JsonValue exp || exp.GetValue<double>() + options.ClockToleranceSeconds < now) throw new OxigenException("invalid_token", "The token has expired.");
        if (claims["nbf"] is JsonValue nbf && nbf.GetValue<double>() - options.ClockToleranceSeconds > now) throw new OxigenException("invalid_token", "The token is not valid yet.");
        if (audience is not null)
        {
            var matches = claims["aud"] switch
            {
                JsonArray list => list.Any(entry => entry?.GetValue<string>() == audience),
                JsonValue single => single.GetValue<string>() == audience,
                _ => false,
            };
            if (!matches) throw new OxigenException("invalid_token", "The token is for another audience.");
        }
        return claims;
    }

    /// <summary>Validate an RFC 9068 access token for your API.</summary>
    public async Task<JsonObject> VerifyAccessTokenAsync(string token, string? audience = null, IEnumerable<string>? requiredScopes = null, CancellationToken cancellation = default)
    {
        var target = audience ?? options.Audience ?? throw new OxigenException("configuration_error", "Audience is required to validate access tokens.");
        var claims = await VerifyAsync(token, target, "at+jwt", cancellation).ConfigureAwait(false);
        var granted = (claims["scope"]?.GetValue<string>() ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var missing = (requiredScopes ?? []).Where(scope => !granted.Contains(scope)).ToArray();
        if (missing.Length > 0) throw new OxigenException("insufficient_scope", $"Missing scope: {string.Join(' ', missing)}.");
        return claims;
    }

    private (string Id, string? Secret) Client() => options.ClientId is { } id ? (id, options.ClientSecret) : throw new OxigenException("configuration_error", "ClientId is required for this call.");

    private AuthenticationHeaderValue? ClientAuthentication(Dictionary<string, string> parameters)
    {
        var (id, secret) = Client();
        if (secret is null)
        {
            parameters["client_id"] = id;
            return null;
        }
        var credentials = $"{Uri.EscapeDataString(id)}:{Uri.EscapeDataString(secret)}";
        return new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials)));
    }

    private async Task<JsonObject> TokenAsync(Dictionary<string, string> parameters, CancellationToken cancellation)
    {
        var authorization = ClientAuthentication(parameters);
        var (status, body) = await SendAsync(HttpMethod.Post, await EndpointAsync("token_endpoint", cancellation).ConfigureAwait(false), new FormUrlEncodedContent(parameters), authorization, cancellation).ConfigureAwait(false);
        if (status != 200 || body["access_token"] is null)
        {
            var error = body["error"]?.GetValue<string>();
            throw new OxigenException("token_error", body["error_description"]?.GetValue<string>() ?? error ?? "The token request failed.", status, error);
        }
        return body;
    }

    /// <summary>Returns the URL to redirect to; store the transaction until the callback.</summary>
    public async Task<(string Url, LoginTransaction Transaction)> AuthorizationUrlAsync(string redirectUri, IEnumerable<string>? scopes = null, CancellationToken cancellation = default)
    {
        var (clientId, _) = Client();
        string Random() => Base64Url(RandomNumberGenerator.GetBytes(32));
        var transaction = new LoginTransaction(Random(), Random(), Random(), redirectUri, DateTimeOffset.UtcNow);
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(transaction.CodeVerifier)));
        var query = new Dictionary<string, string>
        {
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["response_type"] = "code",
            ["scope"] = string.Join(' ', scopes ?? ["openid", "profile", "email"]),
            ["state"] = transaction.State,
            ["nonce"] = transaction.Nonce,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
        };
        var encoded = string.Join('&', query.Select(pair => $"{Uri.EscapeDataString(pair.Key)}={Uri.EscapeDataString(pair.Value)}"));
        return ($"{await EndpointAsync("authorization_endpoint", cancellation).ConfigureAwait(false)}?{encoded}", transaction);
    }

    private static bool Same(string? a, string? b) => a is not null && b is not null && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    /// <summary>Exchange the code from the callback URL; the result holds the tokens and the verified ID token "claims".</summary>
    public async Task<JsonObject> HandleCallbackAsync(string callbackUrl, LoginTransaction transaction, CancellationToken cancellation = default)
    {
        if (DateTimeOffset.UtcNow - transaction.CreatedAt > TimeSpan.FromMinutes(10)) throw new OxigenException("invalid_state", "The sign-in took too long; start again.");
        var parameters = new Dictionary<string, string>();
        foreach (var pair in new Uri(callbackUrl).Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var at = pair.IndexOf('=');
            if (at > 0) parameters[Uri.UnescapeDataString(pair[..at].Replace('+', ' '))] = Uri.UnescapeDataString(pair[(at + 1)..].Replace('+', ' '));
        }
        if (!Same(parameters.GetValueOrDefault("state"), transaction.State)) throw new OxigenException("invalid_state", "The sign-in response does not belong to this session.");
        if (parameters.TryGetValue("iss", out var iss) && iss.TrimEnd('/') != Issuer) throw new OxigenException("issuer_mismatch", "The response came from another issuer (RFC 9207).");
        if (parameters.TryGetValue("error", out var error)) throw new OxigenException("authorization_error", parameters.GetValueOrDefault("error_description") ?? error, error: error);
        if (!parameters.TryGetValue("code", out var code)) throw new OxigenException("authorization_error", "The response has no authorization code.");
        var tokens = await TokenAsync(new() { ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = transaction.RedirectUri, ["code_verifier"] = transaction.CodeVerifier }, cancellation).ConfigureAwait(false);
        var idToken = tokens["id_token"]?.GetValue<string>() ?? throw new OxigenException("invalid_id_token", "No ID token was returned.");
        var claims = await VerifyAsync(idToken, options.ClientId, null, cancellation).ConfigureAwait(false);
        if (!Same(claims["nonce"]?.GetValue<string>(), transaction.Nonce)) throw new OxigenException("invalid_id_token", "The ID token nonce does not match.");
        tokens["claims"] = claims.DeepClone();
        return tokens;
    }

    public Task<JsonObject> RefreshAsync(string refreshToken, CancellationToken cancellation = default) =>
        TokenAsync(new() { ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken }, cancellation);

    /// <summary>Machine-to-machine token for a registered API (its identifier is the resource).</summary>
    public Task<JsonObject> ClientCredentialsAsync(string resource, IEnumerable<string>? scopes = null, CancellationToken cancellation = default)
    {
        var parameters = new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["resource"] = resource };
        if (scopes?.Any() == true) parameters["scope"] = string.Join(' ', scopes);
        return TokenAsync(parameters, cancellation);
    }

    public async Task RevokeAsync(string token, string? hint = null, CancellationToken cancellation = default)
    {
        var parameters = new Dictionary<string, string> { ["token"] = token };
        if (hint is not null) parameters["token_type_hint"] = hint;
        var authorization = ClientAuthentication(parameters);
        var (status, body) = await SendAsync(HttpMethod.Post, await EndpointAsync("revocation_endpoint", cancellation).ConfigureAwait(false), new FormUrlEncodedContent(parameters), authorization, cancellation).ConfigureAwait(false);
        if (status != 200) throw new OxigenException("token_error", "Revocation failed.", status, body["error"]?.GetValue<string>());
    }

    // ------------------------------------------------------------------ management API

    internal async Task<JsonObject> CallAsync(HttpMethod method, string path, object? body, CancellationToken cancellation)
    {
        var apiKey = options.ApiKey ?? throw new OxigenException("configuration_error", "ApiKey is required for the management API.");
        var content = body is null ? null : new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        var (status, result) = await SendAsync(method, $"{Issuer}/api/v1{path}", content, new AuthenticationHeaderValue("Bearer", apiKey), cancellation).ConfigureAwait(false);
        if (status >= 400)
        {
            var error = result["error"] is JsonValue value && value.TryGetValue<string>(out var text) ? text : "api_error";
            throw new OxigenException("api_error", result["error_description"]?.GetValue<string>() ?? error, status, error);
        }
        return result;
    }
}

/// <summary>Workspace users through the management API.</summary>
public sealed class UsersApi
{
    private readonly OxigenClient client;
    internal UsersApi(OxigenClient client) => this.client = client;

    private static string Id(string value) =>
        System.Text.RegularExpressions.Regex.IsMatch(value, "^[0-9a-f-]{36}$") ? value : throw new OxigenException("configuration_error", "User IDs are UUIDs.");

    public Task<JsonObject> ListAsync(string? email = null, string? status = null, int? limit = null, string? after = null, CancellationToken cancellation = default)
    {
        var query = new Dictionary<string, string?> { ["email"] = email, ["status"] = status, ["limit"] = limit?.ToString(), ["after"] = after }
            .Where(pair => pair.Value is not null)
            .Select(pair => $"{pair.Key}={Uri.EscapeDataString(pair.Value!)}");
        var suffix = string.Join('&', query);
        return client.CallAsync(HttpMethod.Get, suffix.Length > 0 ? $"/users?{suffix}" : "/users", null, cancellation);
    }

    public async Task<JsonObject?> FindByEmailAsync(string email, CancellationToken cancellation = default) =>
        (await ListAsync(email, limit: 1, cancellation: cancellation).ConfigureAwait(false))["users"] is JsonArray { Count: > 0 } users ? users[0] as JsonObject : null;

    public Task<JsonObject> GetAsync(string id, CancellationToken cancellation = default) => client.CallAsync(HttpMethod.Get, $"/users/{Id(id)}", null, cancellation);

    public Task<JsonObject> CreateAsync(string email, string? givenName = null, string? familyName = null, CancellationToken cancellation = default)
    {
        var body = new Dictionary<string, string> { ["email"] = email };
        if (givenName is not null) body["given_name"] = givenName;
        if (familyName is not null) body["family_name"] = familyName;
        return client.CallAsync(HttpMethod.Post, "/users", body, cancellation);
    }

    public Task<JsonObject> UpdateAsync(string id, IDictionary<string, string> changes, CancellationToken cancellation = default) =>
        client.CallAsync(HttpMethod.Patch, $"/users/{Id(id)}", changes.Where(pair => pair.Key is "given_name" or "family_name" or "name").ToDictionary(), cancellation);

    public Task<JsonObject> SuspendAsync(string id, CancellationToken cancellation = default) => client.CallAsync(HttpMethod.Post, $"/users/{Id(id)}/suspend", null, cancellation);
    public Task<JsonObject> ReactivateAsync(string id, CancellationToken cancellation = default) => client.CallAsync(HttpMethod.Post, $"/users/{Id(id)}/reactivate", null, cancellation);
    public Task<JsonObject> DeleteAsync(string id, CancellationToken cancellation = default) => client.CallAsync(HttpMethod.Delete, $"/users/{Id(id)}", null, cancellation);
}
