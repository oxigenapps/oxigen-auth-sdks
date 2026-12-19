"""SDK conformance scenario (run by tests/security/server-sdks.test.ts against a mock issuer)."""
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from oxigen_auth import Oxigen, OxigenError  # noqa: E402

env = os.environ
issuer = env["OXIGEN_TEST_ISSUER"]
client = Oxigen(issuer, client_id="oxa_sdk_client", client_secret="oxs_sdk_secret", api_key=env["OXIGEN_TEST_API_KEY"], audience="https://api.example.test/orders")
result = {}


def code_of(call):
    try:
        call()
        return "no error"
    except OxigenError as error:
        return error.error or error.code if error.code == "api_error" else error.code


result["metadataIssuer"] = client.metadata()["issuer"] == issuer
token = client.client_credentials("https://api.example.test/orders", ["orders:read"])["access_token"]
result["clientCredentialsSub"] = client.verify_access_token(token, scopes=["orders:read"])["sub"]
result["forged"] = code_of(lambda: client.verify_access_token(env["OXIGEN_TEST_FORGED"]))
result["otherAudience"] = code_of(lambda: client.verify_access_token(env["OXIGEN_TEST_OTHER_AUDIENCE"]))
result["expired"] = code_of(lambda: client.verify_access_token(env["OXIGEN_TEST_EXPIRED"]))
result["missingScope"] = code_of(lambda: client.verify_access_token(token, scopes=["orders:write"]))

url, transaction = client.authorization_url("https://app.example.test/callback")
with urllib.request.urlopen(url.replace("/auth?", "/test/authorize?")) as response:
    callback = json.loads(response.read())["callback"]
result["badState"] = code_of(lambda: client.handle_callback(callback.replace(transaction.state, "forged-state"), transaction))
login = client.handle_callback(callback, transaction)
result["loginSub"] = login["claims"]["sub"]
result["loginEmail"] = login["claims"]["email"]
result["refreshed"] = bool(client.refresh(login["refresh_token"])["access_token"])
client.revoke(login["access_token"], "access_token")
result["revoked"] = True

created = client.users.create("grace@example.test", given_name="Grace")
result["userCreated"] = created["status"]
result["userFound"] = (client.users.find_by_email("grace@example.test") or {}).get("id") == created["id"]
result["userSuspended"] = client.users.suspend(created["id"])["status"]
result["duplicate"] = code_of(lambda: client.users.create("grace@example.test"))
result["userDeleted"] = client.users.delete(created["id"])["deleted"] is True
bad = Oxigen(issuer, api_key="oxk_" + "b2" * 12 + "_" + "Z" * 43)
try:
    bad.users.list()
    result["unauthorized"] = 0
except OxigenError as error:
    result["unauthorized"] = error.status
print(json.dumps(result))
