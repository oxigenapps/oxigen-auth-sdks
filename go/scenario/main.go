// SDK conformance scenario (run by tests/security/server-sdks.test.ts against a mock issuer).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"go.oxigen.ca/auth/oxigen"
)

func codeOf(err error) string {
	if err == nil {
		return "no error"
	}
	if e, ok := oxigen.AsError(err); ok {
		if e.Code == "api_error" {
			return e.APIErr
		}
		return e.Code
	}
	return err.Error()
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func main() {
	ctx := context.Background()
	issuer := os.Getenv("OXIGEN_TEST_ISSUER")
	client := must(oxigen.New(oxigen.Options{Issuer: issuer, ClientID: "oxa_sdk_client", ClientSecret: "oxs_sdk_secret", APIKey: os.Getenv("OXIGEN_TEST_API_KEY"), Audience: "https://api.example.test/orders"}))
	result := map[string]any{}
	metadata := must(client.Metadata(ctx))
	result["metadataIssuer"] = metadata["issuer"] == issuer
	token := must(client.ClientCredentials(ctx, "https://api.example.test/orders", "orders:read"))["access_token"].(string)
	result["clientCredentialsSub"] = must(client.VerifyAccessToken(ctx, token, "", "orders:read"))["sub"]
	_, err := client.VerifyAccessToken(ctx, os.Getenv("OXIGEN_TEST_FORGED"), "")
	result["forged"] = codeOf(err)
	_, err = client.VerifyAccessToken(ctx, os.Getenv("OXIGEN_TEST_OTHER_AUDIENCE"), "")
	result["otherAudience"] = codeOf(err)
	_, err = client.VerifyAccessToken(ctx, os.Getenv("OXIGEN_TEST_EXPIRED"), "")
	result["expired"] = codeOf(err)
	_, err = client.VerifyAccessToken(ctx, token, "", "orders:write")
	result["missingScope"] = codeOf(err)

	address, transaction, err := client.AuthorizationURL(ctx, "https://app.example.test/callback")
	if err != nil {
		panic(err)
	}
	response := must(http.Get(strings.Replace(address, "/auth?", "/test/authorize?", 1)))
	raw, _ := io.ReadAll(response.Body)
	response.Body.Close()
	var step map[string]string
	_ = json.Unmarshal(raw, &step)
	callback := step["callback"]
	_, err = client.HandleCallback(ctx, strings.Replace(callback, transaction.State, "forged-state", 1), transaction)
	result["badState"] = codeOf(err)
	login := must(client.HandleCallback(ctx, callback, transaction))
	claims := login["claims"].(oxigen.Claims)
	result["loginSub"] = claims["sub"]
	result["loginEmail"] = claims["email"]
	refreshed := must(client.Refresh(ctx, login["refresh_token"].(string)))
	result["refreshed"] = refreshed["access_token"] != nil
	if err := client.Revoke(ctx, login["access_token"].(string), "access_token"); err != nil {
		panic(err)
	}
	result["revoked"] = true

	created := must(client.Users.Create(ctx, "grace@example.test", "Grace", ""))
	id := created["id"].(string)
	result["userCreated"] = created["status"]
	found := must(client.Users.FindByEmail(ctx, "grace@example.test"))
	result["userFound"] = found != nil && found["id"] == id
	result["userSuspended"] = must(client.Users.Suspend(ctx, id))["status"]
	_, err = client.Users.Create(ctx, "grace@example.test", "", "")
	result["duplicate"] = codeOf(err)
	result["userDeleted"] = must(client.Users.Delete(ctx, id))["deleted"] == true
	bad := must(oxigen.New(oxigen.Options{Issuer: issuer, APIKey: "oxk_" + strings.Repeat("b2", 12) + "_" + strings.Repeat("Z", 43)}))
	if _, err := bad.Users.List(ctx, "", "", 0, ""); err != nil {
		e, _ := oxigen.AsError(err)
		result["unauthorized"] = e.Status
	} else {
		result["unauthorized"] = 0
	}
	output, _ := json.Marshal(result)
	fmt.Println(string(output))
}
