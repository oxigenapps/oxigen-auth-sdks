// Package oxigen is Oxigen Auth for Go servers (SDK-006), standard library only:
// authorization code flow with PKCE, state, nonce and RFC 9207 checks; ID token and RFC 9068
// access token validation (RS256, ES256); refresh, revocation and client credentials; and the
// users management API with an application API key.
package oxigen

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Error carries a stable machine-readable Code, plus the HTTP status and API error when there was one.
type Error struct {
	Code    string
	Message string
	Status  int
	APIErr  string
}

func (e *Error) Error() string { return e.Message }

func fail(code, message string) *Error { return &Error{Code: code, Message: message} }

// Options configure a Client.
type Options struct {
	Issuer         string
	ClientID       string
	ClientSecret   string
	APIKey         string
	Audience       string
	Timeout        time.Duration
	ClockTolerance time.Duration
	HTTPClient     *http.Client
}

// LoginTransaction must be kept server-side between the redirect and the callback.
type LoginTransaction struct {
	State, Nonce, CodeVerifier, RedirectURI string
	CreatedAt                               time.Time
}

// Client talks to one Oxigen workspace issuer.
type Client struct {
	opts      Options
	Issuer    string
	http      *http.Client
	mu        sync.Mutex
	metadata  map[string]any
	keys      map[string]crypto.PublicKey
	keysAt    time.Time
	Users     *Users
}

var apiKeyPattern = regexp.MustCompile(`^oxk_[0-9a-f]{24}_[A-Za-z0-9_-]{43}$`)

// New validates the options and returns a Client.
func New(opts Options) (*Client, error) {
	parsed, err := url.Parse(opts.Issuer)
	if err != nil {
		return nil, fail("configuration_error", "issuer must be an https URL")
	}
	host := parsed.Hostname()
	local := host == "localhost" || host == "127.0.0.1" || strings.HasSuffix(host, ".localhost")
	if !(parsed.Scheme == "https" || (local && parsed.Scheme == "http")) || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fail("configuration_error", "issuer must be an https URL")
	}
	if opts.APIKey != "" && !apiKeyPattern.MatchString(opts.APIKey) {
		return nil, fail("configuration_error", "APIKey is not an Oxigen API key")
	}
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.ClockTolerance == 0 {
		opts.ClockTolerance = 5 * time.Second
	}
	if opts.ClockTolerance < 0 || opts.ClockTolerance > 5*time.Minute {
		return nil, fail("configuration_error", "ClockTolerance must be from 0 to 300 seconds")
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: opts.Timeout}
	}
	// Credentials are never forwarded on redirects.
	copied := *httpClient
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c := &Client{opts: opts, Issuer: strings.TrimRight(opts.Issuer, "/"), http: &copied, keys: map[string]crypto.PublicKey{}}
	c.Users = &Users{client: c}
	return c, nil
}

// ------------------------------------------------------------------ HTTP

func (c *Client) send(ctx context.Context, method, target string, headers map[string]string, body []byte) (int, map[string]any, error) {
	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = bytes.NewReader(nil)
	}
	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, nil, fail("configuration_error", "invalid request URL")
	}
	request.Header.Set("Accept", "application/json")
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, fail("network_error", "Oxigen could not be reached")
	}
	defer response.Body.Close()
	result := map[string]any{}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<20))
	decoder.UseNumber()
	_ = decoder.Decode(&result)
	return response.StatusCode, result, nil
}

// Metadata returns the issuer's discovery document (cached).
func (c *Client) Metadata(ctx context.Context) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.metadata != nil {
		return c.metadata, nil
	}
	status, document, err := c.send(ctx, http.MethodGet, c.Issuer+"/.well-known/openid-configuration", nil, nil)
	if err != nil {
		return nil, err
	}
	if status != 200 || document["token_endpoint"] == nil || document["jwks_uri"] == nil {
		return nil, fail("discovery_failed", "the issuer metadata could not be loaded")
	}
	if strings.TrimRight(fmt.Sprint(document["issuer"]), "/") != c.Issuer {
		return nil, fail("issuer_mismatch", "the metadata names a different issuer")
	}
	c.metadata = document
	return document, nil
}

func (c *Client) endpoint(ctx context.Context, name string) (string, error) {
	document, err := c.Metadata(ctx)
	if err != nil {
		return "", err
	}
	value, ok := document[name].(string)
	if !ok || value == "" {
		return "", fail("discovery_failed", "the issuer has no "+name)
	}
	return value, nil
}

func decode(value string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "=")) }

func (c *Client) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	jwksURI, err := c.endpoint(ctx, "jwks_uri")
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, known := c.keys[kid]
	if (!known && time.Since(c.keysAt) > 30*time.Second) || time.Since(c.keysAt) > 10*time.Minute {
		status, document, err := c.send(ctx, http.MethodGet, jwksURI, nil, nil)
		if err != nil {
			return nil, err
		}
		list, ok := document["keys"].([]any)
		if status != 200 || !ok {
			return nil, fail("discovery_failed", "the issuer keys could not be loaded")
		}
		loaded := map[string]crypto.PublicKey{}
		for _, entry := range list {
			jwk, _ := entry.(map[string]any)
			if use, present := jwk["use"]; present && use != "sig" {
				continue
			}
			id := fmt.Sprint(jwk["kid"])
			switch jwk["kty"] {
			case "RSA":
				n, err1 := decode(fmt.Sprint(jwk["n"]))
				e, err2 := decode(fmt.Sprint(jwk["e"]))
				if err1 == nil && err2 == nil {
					loaded[id] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
				}
			case "EC":
				x, err1 := decode(fmt.Sprint(jwk["x"]))
				y, err2 := decode(fmt.Sprint(jwk["y"]))
				if err1 == nil && err2 == nil && jwk["crv"] == "P-256" {
					loaded[id] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
				}
			}
		}
		c.keys, c.keysAt = loaded, time.Now()
	}
	key, ok := c.keys[kid]
	if !ok {
		return nil, fail("invalid_token", "the token was signed with an unknown key")
	}
	return key, nil
}

// ------------------------------------------------------------------ tokens

// Claims of a verified token.
type Claims map[string]any

func number(value any) (float64, bool) {
	switch v := value.(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case float64:
		return v, true
	}
	return 0, false
}

func (c *Client) verify(ctx context.Context, token, audience, typ string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fail("invalid_token", "the token is malformed")
	}
	var header map[string]any
	claims := Claims{}
	rawHeader, err1 := decode(parts[0])
	rawClaims, err2 := decode(parts[1])
	signature, err3 := decode(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(rawHeader, &header) != nil {
		return nil, fail("invalid_token", "the token is malformed")
	}
	decoder := json.NewDecoder(bytes.NewReader(rawClaims))
	decoder.UseNumber()
	if decoder.Decode(&claims) != nil {
		return nil, fail("invalid_token", "the token is malformed")
	}
	alg := fmt.Sprint(header["alg"])
	if alg != "RS256" && alg != "ES256" {
		return nil, fail("invalid_token", "only RS256 and ES256 tokens are accepted")
	}
	if typ != "" {
		got := strings.ToLower(fmt.Sprint(header["typ"]))
		if got != typ && got != "application/"+typ {
			return nil, fail("invalid_token", "the token has the wrong type")
		}
	}
	key, err := c.key(ctx, fmt.Sprint(header["kid"]))
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	valid := false
	switch k := key.(type) {
	case *rsa.PublicKey:
		valid = alg == "RS256" && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], signature) == nil
	case *ecdsa.PublicKey:
		valid = alg == "ES256" && len(signature) == 64 && ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	}
	if !valid {
		return nil, fail("invalid_token", "the token signature is not valid")
	}
	now := float64(time.Now().Unix())
	tolerance := c.opts.ClockTolerance.Seconds()
	if claims["iss"] != c.Issuer {
		return nil, fail("invalid_token", "the token was issued by another issuer")
	}
	if exp, ok := number(claims["exp"]); !ok || exp+tolerance < now {
		return nil, fail("invalid_token", "the token has expired")
	}
	if nbf, ok := number(claims["nbf"]); ok && nbf-tolerance > now {
		return nil, fail("invalid_token", "the token is not valid yet")
	}
	if audience != "" {
		matches := false
		switch aud := claims["aud"].(type) {
		case string:
			matches = aud == audience
		case []any:
			for _, entry := range aud {
				matches = matches || entry == audience
			}
		}
		if !matches {
			return nil, fail("invalid_token", "the token is for another audience")
		}
	}
	return claims, nil
}

// VerifyAccessToken validates an RFC 9068 access token for your API ("" audience = Options.Audience).
func (c *Client) VerifyAccessToken(ctx context.Context, token, audience string, requiredScopes ...string) (Claims, error) {
	if audience == "" {
		audience = c.opts.Audience
	}
	if audience == "" {
		return nil, fail("configuration_error", "audience is required to validate access tokens")
	}
	claims, err := c.verify(ctx, token, audience, "at+jwt")
	if err != nil {
		return nil, err
	}
	granted := strings.Fields(fmt.Sprint(claims["scope"]))
	var missing []string
	for _, scope := range requiredScopes {
		found := false
		for _, have := range granted {
			found = found || have == scope
		}
		if !found {
			missing = append(missing, scope)
		}
	}
	if len(missing) > 0 {
		return nil, fail("insufficient_scope", "missing scope: "+strings.Join(missing, " "))
	}
	return claims, nil
}

func (c *Client) clientAuth(values url.Values) (map[string]string, error) {
	if c.opts.ClientID == "" {
		return nil, fail("configuration_error", "ClientID is required for this call")
	}
	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if c.opts.ClientSecret != "" {
		credentials := url.QueryEscape(c.opts.ClientID) + ":" + url.QueryEscape(c.opts.ClientSecret)
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
	} else {
		values.Set("client_id", c.opts.ClientID)
	}
	return headers, nil
}

func (c *Client) token(ctx context.Context, values url.Values) (map[string]any, error) {
	headers, err := c.clientAuth(values)
	if err != nil {
		return nil, err
	}
	endpoint, err := c.endpoint(ctx, "token_endpoint")
	if err != nil {
		return nil, err
	}
	status, body, err := c.send(ctx, http.MethodPost, endpoint, headers, []byte(values.Encode()))
	if err != nil {
		return nil, err
	}
	if status != 200 || body["access_token"] == nil {
		code, _ := body["error"].(string)
		message, _ := body["error_description"].(string)
		if message == "" {
			message = "the token request failed"
		}
		return nil, &Error{Code: "token_error", Message: message, Status: status, APIErr: code}
	}
	return body, nil
}

func random() string {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(bytes)
}

// AuthorizationURL returns the URL to redirect to and the transaction to keep until the callback.
func (c *Client) AuthorizationURL(ctx context.Context, redirectURI string, scopes ...string) (string, LoginTransaction, error) {
	if c.opts.ClientID == "" {
		return "", LoginTransaction{}, fail("configuration_error", "ClientID is required for this call")
	}
	endpoint, err := c.endpoint(ctx, "authorization_endpoint")
	if err != nil {
		return "", LoginTransaction{}, err
	}
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	transaction := LoginTransaction{State: random(), Nonce: random(), CodeVerifier: random(), RedirectURI: redirectURI, CreatedAt: time.Now()}
	challenge := sha256.Sum256([]byte(transaction.CodeVerifier))
	query := url.Values{
		"client_id":             {c.opts.ClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {transaction.State},
		"nonce":                 {transaction.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	return endpoint + "?" + query.Encode(), transaction, nil
}

func same(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// HandleCallback exchanges the code; the result holds the tokens and the verified ID token under "claims".
func (c *Client) HandleCallback(ctx context.Context, callbackURL string, transaction LoginTransaction) (map[string]any, error) {
	if time.Since(transaction.CreatedAt) > 10*time.Minute {
		return nil, fail("invalid_state", "the sign-in took too long; start again")
	}
	parsed, err := url.Parse(callbackURL)
	if err != nil {
		return nil, fail("authorization_error", "the callback URL is invalid")
	}
	params := parsed.Query()
	if !same(params.Get("state"), transaction.State) {
		return nil, fail("invalid_state", "the sign-in response does not belong to this session")
	}
	if params.Has("iss") && strings.TrimRight(params.Get("iss"), "/") != c.Issuer {
		return nil, fail("issuer_mismatch", "the response came from another issuer (RFC 9207)")
	}
	if params.Has("error") {
		return nil, &Error{Code: "authorization_error", Message: params.Get("error"), APIErr: params.Get("error")}
	}
	if params.Get("code") == "" {
		return nil, fail("authorization_error", "the response has no authorization code")
	}
	tokens, err := c.token(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {params.Get("code")}, "redirect_uri": {transaction.RedirectURI}, "code_verifier": {transaction.CodeVerifier}})
	if err != nil {
		return nil, err
	}
	idToken, _ := tokens["id_token"].(string)
	if idToken == "" {
		return nil, fail("invalid_id_token", "no ID token was returned")
	}
	claims, err := c.verify(ctx, idToken, c.opts.ClientID, "")
	if err != nil {
		return nil, err
	}
	if nonce, _ := claims["nonce"].(string); !same(nonce, transaction.Nonce) {
		return nil, fail("invalid_id_token", "the ID token nonce does not match")
	}
	tokens["claims"] = claims
	return tokens, nil
}

// Refresh exchanges a refresh token (rotating).
func (c *Client) Refresh(ctx context.Context, refreshToken string) (map[string]any, error) {
	return c.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
}

// ClientCredentials gets a machine-to-machine token for a registered API (its identifier is the resource).
func (c *Client) ClientCredentials(ctx context.Context, resource string, scopes ...string) (map[string]any, error) {
	values := url.Values{"grant_type": {"client_credentials"}, "resource": {resource}}
	if len(scopes) > 0 {
		values.Set("scope", strings.Join(scopes, " "))
	}
	return c.token(ctx, values)
}

// Revoke revokes a token; hint may be "access_token", "refresh_token" or "".
func (c *Client) Revoke(ctx context.Context, token, hint string) error {
	values := url.Values{"token": {token}}
	if hint != "" {
		values.Set("token_type_hint", hint)
	}
	headers, err := c.clientAuth(values)
	if err != nil {
		return err
	}
	endpoint, err := c.endpoint(ctx, "revocation_endpoint")
	if err != nil {
		return err
	}
	status, body, err := c.send(ctx, http.MethodPost, endpoint, headers, []byte(values.Encode()))
	if err != nil {
		return err
	}
	if status != 200 {
		code, _ := body["error"].(string)
		return &Error{Code: "token_error", Message: "revocation failed", Status: status, APIErr: code}
	}
	return nil
}

// ------------------------------------------------------------------ management API

func (c *Client) call(ctx context.Context, method, path string, body any) (map[string]any, error) {
	if c.opts.APIKey == "" {
		return nil, fail("configuration_error", "APIKey is required for the management API")
	}
	headers := map[string]string{"Authorization": "Bearer " + c.opts.APIKey}
	var payload []byte
	if body != nil {
		headers["Content-Type"] = "application/json"
		payload, _ = json.Marshal(body)
	}
	status, result, err := c.send(ctx, method, c.Issuer+"/api/v1"+path, headers, payload)
	if err != nil {
		return nil, err
	}
	if status >= 400 {
		code, ok := result["error"].(string)
		if !ok {
			code = "api_error"
		}
		message, _ := result["error_description"].(string)
		if message == "" {
			message = code
		}
		return nil, &Error{Code: "api_error", Message: message, Status: status, APIErr: code}
	}
	return result, nil
}

// Users manages workspace users through the management API.
type Users struct{ client *Client }

var userID = regexp.MustCompile(`^[0-9a-f-]{36}$`)

func checkID(id string) error {
	if !userID.MatchString(id) {
		return fail("configuration_error", "user IDs are UUIDs")
	}
	return nil
}

// List pages through users; pass the returned "next" as after.
func (u *Users) List(ctx context.Context, email, status string, limit int, after string) (map[string]any, error) {
	query := url.Values{}
	for key, value := range map[string]string{"email": email, "status": status, "after": after} {
		if value != "" {
			query.Set(key, value)
		}
	}
	if limit > 0 {
		query.Set("limit", fmt.Sprint(limit))
	}
	path := "/users"
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return u.client.call(ctx, http.MethodGet, path, nil)
}

// FindByEmail returns the user with the email, or nil.
func (u *Users) FindByEmail(ctx context.Context, email string) (map[string]any, error) {
	page, err := u.List(ctx, email, "", 1, "")
	if err != nil {
		return nil, err
	}
	if users, ok := page["users"].([]any); ok && len(users) > 0 {
		user, _ := users[0].(map[string]any)
		return user, nil
	}
	return nil, nil
}

// Get returns one user.
func (u *Users) Get(ctx context.Context, id string) (map[string]any, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return u.client.call(ctx, http.MethodGet, "/users/"+id, nil)
}

// Create creates a pending user.
func (u *Users) Create(ctx context.Context, email, givenName, familyName string) (map[string]any, error) {
	body := map[string]string{"email": email}
	if givenName != "" {
		body["given_name"] = givenName
	}
	if familyName != "" {
		body["family_name"] = familyName
	}
	return u.client.call(ctx, http.MethodPost, "/users", body)
}

func (u *Users) action(ctx context.Context, method, id, suffix string) (map[string]any, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return u.client.call(ctx, method, "/users/"+id+suffix, nil)
}

// Suspend ends every session and token of the user at once.
func (u *Users) Suspend(ctx context.Context, id string) (map[string]any, error) {
	return u.action(ctx, http.MethodPost, id, "/suspend")
}

// Reactivate restores a suspended user.
func (u *Users) Reactivate(ctx context.Context, id string) (map[string]any, error) {
	return u.action(ctx, http.MethodPost, id, "/reactivate")
}

// Delete permanently erases the user's personal data.
func (u *Users) Delete(ctx context.Context, id string) (map[string]any, error) {
	return u.action(ctx, http.MethodDelete, id, "")
}

// AsError unwraps an *Error.
func AsError(err error) (*Error, bool) {
	var target *Error
	ok := errors.As(err, &target)
	return target, ok
}
