"""Oxigen Auth for Python servers (SDK-006).

Standard library only:

- Sign-in for server-side web applications: authorization code flow with PKCE, state, nonce and
  RFC 9207 issuer checks; ID tokens verified against the issuer's published keys.
- Refresh, revocation and client credentials (machine-to-machine) tokens.
- RFC 9068 JWT access token validation for your APIs (RS256).
- The management API (users) with an application API key created in the Tenant portal.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

__all__ = ["Oxigen", "OxigenError", "LoginTransaction", "Users"]
__version__ = "0.1.0"

_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


class OxigenError(Exception):
    """A failure with a stable machine-readable ``code`` (and the API ``error`` when there was one)."""

    def __init__(self, code: str, message: str, status: Optional[int] = None, error: Optional[str] = None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.error = error


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _verify_rs256(jwk: Dict[str, Any], signing_input: bytes, signature: bytes) -> bool:
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 §8.2.2), verification only."""
    n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
    size = (n.bit_length() + 7) // 8
    if size < 256 or len(signature) != size:  # 2048-bit keys or larger
        return False
    encoded = pow(int.from_bytes(signature, "big"), e, n).to_bytes(size, "big")
    digest = hashlib.sha256(signing_input).digest()
    expected = b"\x00\x01" + b"\xff" * (size - 3 - len(_SHA256_DIGEST_INFO) - len(digest)) + b"\x00" + _SHA256_DIGEST_INFO + digest
    return hmac.compare_digest(encoded, expected)


@dataclass
class LoginTransaction:
    """Keep this server-side (for example in the session) between redirect and callback."""

    state: str
    nonce: str
    code_verifier: str
    redirect_uri: str
    created_at: float = field(default_factory=time.time)


class Oxigen:
    def __init__(
        self,
        issuer: str,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        api_key: Optional[str] = None,
        audience: Optional[str] = None,
        clock_tolerance: int = 5,
        timeout: float = 10.0,
    ):
        parsed = urllib.parse.urlparse(issuer)
        local = parsed.hostname in ("localhost", "127.0.0.1")
        if parsed.scheme not in ("https",) + (("http",) if local else ()) or parsed.query or parsed.fragment:
            raise OxigenError("configuration_error", "issuer must be an https URL.")
        if api_key is not None and not _api_key_pattern(api_key):
            raise OxigenError("configuration_error", "api_key is not an Oxigen API key.")
        if not 0 <= clock_tolerance <= 300:
            raise OxigenError("configuration_error", "clock_tolerance must be from 0 to 300 seconds.")
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.api_key = api_key
        self.audience = audience
        self.clock_tolerance = clock_tolerance
        self.timeout = timeout
        self._metadata: Optional[Dict[str, Any]] = None
        self._keys: Dict[str, Dict[str, Any]] = {}
        self._keys_loaded_at = 0.0
        self._lock = threading.Lock()
        self.users = Users(self)

    # ------------------------------------------------------------------ HTTP

    def _request(self, method: str, url: str, headers: Optional[Dict[str, str]] = None, body: Optional[bytes] = None):
        request = urllib.request.Request(url, data=body, method=method, headers={"Accept": "application/json", **(headers or {})})
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()
        except (urllib.error.URLError, TimeoutError, OSError):
            raise OxigenError("network_error", "Oxigen could not be reached.")

    def _json(self, method: str, url: str, **kwargs) -> tuple:
        status, raw = self._request(method, url, **kwargs)
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            data = {}
        return status, data if isinstance(data, dict) else {}

    def metadata(self) -> Dict[str, Any]:
        with self._lock:
            if self._metadata is None:
                status, document = self._json("GET", f"{self.issuer}/.well-known/openid-configuration")
                if status != 200 or not document.get("token_endpoint") or not document.get("jwks_uri"):
                    raise OxigenError("discovery_failed", "The issuer metadata could not be loaded.")
                if str(document.get("issuer", "")).rstrip("/") != self.issuer:
                    raise OxigenError("issuer_mismatch", "The metadata names a different issuer.")
                self._metadata = document
            return self._metadata

    def _key(self, kid: Optional[str]) -> Dict[str, Any]:
        now = time.time()
        if kid not in self._keys or now - self._keys_loaded_at > 600:
            # Refresh at most every 30 seconds when an unknown key appears (rotation).
            if now - self._keys_loaded_at > 30 or not self._keys:
                status, document = self._json("GET", self.metadata()["jwks_uri"])
                if status != 200 or not isinstance(document.get("keys"), list):
                    raise OxigenError("discovery_failed", "The issuer keys could not be loaded.")
                self._keys = {str(key.get("kid")): key for key in document["keys"] if key.get("kty") == "RSA" and key.get("use", "sig") == "sig"}
                self._keys_loaded_at = now
        key = self._keys.get(str(kid))
        if key is None:
            raise OxigenError("invalid_token", "The token was signed with an unknown key.")
        return key

    # ------------------------------------------------------------------ tokens

    def _verify(self, token: str, audience: Optional[str], typ: Optional[str]) -> Dict[str, Any]:
        try:
            header_b64, payload_b64, signature_b64 = token.split(".")
            header = json.loads(_b64url_decode(header_b64))
            claims = json.loads(_b64url_decode(payload_b64))
            signature = _b64url_decode(signature_b64)
        except (ValueError, TypeError):
            raise OxigenError("invalid_token", "The token is malformed.")
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise OxigenError("invalid_token", "The token is malformed.")
        if header.get("alg") != "RS256":
            raise OxigenError("invalid_token", "Only RS256 tokens are accepted.")
        if typ and str(header.get("typ", "")).lower() not in (typ, f"application/{typ}"):
            raise OxigenError("invalid_token", "The token has the wrong type.")
        if not _verify_rs256(self._key(header.get("kid")), f"{header_b64}.{payload_b64}".encode(), signature):
            raise OxigenError("invalid_token", "The token signature is not valid.")
        now = time.time()
        if claims.get("iss") != self.issuer:
            raise OxigenError("invalid_token", "The token was issued by another issuer.")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] + self.clock_tolerance < now:
            raise OxigenError("invalid_token", "The token has expired.")
        if isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] - self.clock_tolerance > now:
            raise OxigenError("invalid_token", "The token is not valid yet.")
        if audience is not None:
            aud = claims.get("aud")
            audiences = aud if isinstance(aud, list) else [aud]
            if audience not in audiences:
                raise OxigenError("invalid_token", "The token is for another audience.")
        return claims

    def verify_access_token(self, token: str, audience: Optional[str] = None, scopes: Optional[List[str]] = None) -> Dict[str, Any]:
        """Validate an RFC 9068 access token for your API. Raises OxigenError(code='invalid_token' | 'insufficient_scope')."""
        expected = audience or self.audience
        if not expected:
            raise OxigenError("configuration_error", "audience is required to validate access tokens.")
        claims = self._verify(token, expected, "at+jwt")
        granted = str(claims.get("scope", "")).split()
        missing = [scope for scope in (scopes or []) if scope not in granted]
        if missing:
            raise OxigenError("insufficient_scope", f"Missing scope: {' '.join(missing)}.")
        return claims

    def _client(self):
        if not self.client_id:
            raise OxigenError("configuration_error", "client_id is required for this call.")
        return self.client_id, self.client_secret

    def _token(self, parameters: Dict[str, str]) -> Dict[str, Any]:
        client_id, client_secret = self._client()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if client_secret:
            credentials = f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(client_secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode()
        else:
            parameters = {**parameters, "client_id": client_id}
        status, data = self._json("POST", self.metadata()["token_endpoint"], headers=headers, body=urllib.parse.urlencode(parameters).encode())
        if status != 200 or not data.get("access_token"):
            raise OxigenError("token_error", str(data.get("error_description") or data.get("error") or "The token request failed."), status, data.get("error"))
        return data

    def authorization_url(self, redirect_uri: str, scopes: Optional[List[str]] = None, **extra: str) -> tuple:
        """Returns ``(url, transaction)``; store the transaction until the callback."""
        client_id, _ = self._client()
        transaction = LoginTransaction(state=_b64url(secrets.token_bytes(32)), nonce=_b64url(secrets.token_bytes(32)), code_verifier=_b64url(secrets.token_bytes(32)), redirect_uri=redirect_uri)
        challenge = _b64url(hashlib.sha256(transaction.code_verifier.encode()).digest())
        query = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes or ["openid", "profile", "email"]),
            "state": transaction.state,
            "nonce": transaction.nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            **extra,
        }
        return f"{self.metadata()['authorization_endpoint']}?{urllib.parse.urlencode(query)}", transaction

    def handle_callback(self, callback_url: str, transaction: LoginTransaction, max_age_seconds: int = 600) -> Dict[str, Any]:
        """Exchange the code from the callback URL; returns tokens plus the verified ``claims`` of the ID token."""
        if time.time() - transaction.created_at > max_age_seconds:
            raise OxigenError("invalid_state", "The sign-in took too long; start again.")
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(callback_url).query))
        if not hmac.compare_digest(params.get("state", ""), transaction.state):
            raise OxigenError("invalid_state", "The sign-in response does not belong to this session.")
        if "iss" in params and params["iss"].rstrip("/") != self.issuer:
            raise OxigenError("issuer_mismatch", "The response came from another issuer (RFC 9207).")
        if "error" in params:
            raise OxigenError("authorization_error", params.get("error_description") or params["error"], error=params["error"])
        if not params.get("code"):
            raise OxigenError("authorization_error", "The response has no authorization code.")
        tokens = self._token({"grant_type": "authorization_code", "code": params["code"], "redirect_uri": transaction.redirect_uri, "code_verifier": transaction.code_verifier})
        if not tokens.get("id_token"):
            raise OxigenError("invalid_id_token", "No ID token was returned.")
        claims = self._verify(tokens["id_token"], self.client_id, None)
        if not hmac.compare_digest(str(claims.get("nonce", "")), transaction.nonce):
            raise OxigenError("invalid_id_token", "The ID token nonce does not match.")
        return {**tokens, "claims": claims}

    def refresh(self, refresh_token: str) -> Dict[str, Any]:
        return self._token({"grant_type": "refresh_token", "refresh_token": refresh_token})

    def client_credentials(self, audience: str, scopes: Optional[List[str]] = None) -> Dict[str, Any]:
        """Machine-to-machine token for a registered API (``resource`` = API identifier)."""
        parameters = {"grant_type": "client_credentials", "resource": audience}
        if scopes:
            parameters["scope"] = " ".join(scopes)
        return self._token(parameters)

    def revoke(self, token: str, hint: Optional[str] = None) -> None:
        client_id, client_secret = self._client()
        endpoint = self.metadata().get("revocation_endpoint")
        if not endpoint:
            raise OxigenError("discovery_failed", "The issuer has no revocation endpoint.")
        parameters = {"token": token, **({"token_type_hint": hint} if hint else {})}
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if client_secret:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(client_secret, safe='')}".encode()).decode()
        else:
            parameters["client_id"] = client_id
        status, data = self._json("POST", endpoint, headers=headers, body=urllib.parse.urlencode(parameters).encode())
        if status != 200:
            raise OxigenError("token_error", str(data.get("error_description") or "Revocation failed."), status, data.get("error"))

    def logout_url(self, id_token_hint: str, post_logout_redirect_uri: Optional[str] = None, state: Optional[str] = None) -> str:
        endpoint = self.metadata().get("end_session_endpoint")
        if not endpoint:
            raise OxigenError("discovery_failed", "The issuer has no logout endpoint.")
        query = {"id_token_hint": id_token_hint, **({"post_logout_redirect_uri": post_logout_redirect_uri} if post_logout_redirect_uri else {}), **({"state": state} if state else {})}
        return f"{endpoint}?{urllib.parse.urlencode(query)}"

    # ------------------------------------------------------------------ management API

    def _call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not self.api_key:
            raise OxigenError("configuration_error", "api_key is required for the management API.")
        headers = {"Authorization": f"Bearer {self.api_key}"}
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode()
        status, data = self._json(method, f"{self.issuer}/api/v1{path}", headers=headers, body=payload)
        if status >= 400:
            error = data.get("error") if isinstance(data.get("error"), str) else "api_error"
            raise OxigenError("api_error", str(data.get("error_description") or error), status, error)
        return data


class Users:
    """Workspace users through the management API (scopes users:read, users:write, users:suspend, users:delete)."""

    def __init__(self, client: Oxigen):
        self._client = client

    @staticmethod
    def _id(value: str) -> str:
        if len(value) != 36 or any(char not in "0123456789abcdef-" for char in value):
            raise OxigenError("configuration_error", "User IDs are UUIDs.")
        return value

    def list(self, email: Optional[str] = None, status: Optional[str] = None, limit: Optional[int] = None, after: Optional[str] = None) -> Dict[str, Any]:
        query = {key: str(value) for key, value in {"email": email, "status": status, "limit": limit, "after": after}.items() if value is not None}
        return self._client._call("GET", "/users" + (f"?{urllib.parse.urlencode(query)}" if query else ""))

    def all(self, status: Optional[str] = None):
        after = None
        while True:
            page = self.list(status=status, limit=100, after=after)
            yield from page.get("users", [])
            after = page.get("next")
            if not after:
                return

    def get(self, user_id: str) -> Dict[str, Any]:
        return self._client._call("GET", f"/users/{self._id(user_id)}")

    def find_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        users = self.list(email=email, limit=1).get("users", [])
        return users[0] if users else None

    def create(self, email: str, given_name: Optional[str] = None, family_name: Optional[str] = None, name: Optional[str] = None) -> Dict[str, Any]:
        body = {key: value for key, value in {"email": email, "given_name": given_name, "family_name": family_name, "name": name}.items() if value is not None}
        return self._client._call("POST", "/users", body)

    def update(self, user_id: str, **changes: str) -> Dict[str, Any]:
        allowed = {key: value for key, value in changes.items() if key in ("given_name", "family_name", "name")}
        return self._client._call("PATCH", f"/users/{self._id(user_id)}", allowed)

    def suspend(self, user_id: str) -> Dict[str, Any]:
        return self._client._call("POST", f"/users/{self._id(user_id)}/suspend")

    def reactivate(self, user_id: str) -> Dict[str, Any]:
        return self._client._call("POST", f"/users/{self._id(user_id)}/reactivate")

    def delete(self, user_id: str) -> Dict[str, Any]:
        return self._client._call("DELETE", f"/users/{self._id(user_id)}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # never follow redirects with credentials
        return None


def _api_key_pattern(value: str) -> bool:
    parts = value.split("_")
    return (
        len(parts) >= 3
        and parts[0] == "oxk"
        and len(parts[1]) == 24
        and all(char in "0123456789abcdef" for char in parts[1])
        and len("_".join(parts[2:])) == 43
    )
