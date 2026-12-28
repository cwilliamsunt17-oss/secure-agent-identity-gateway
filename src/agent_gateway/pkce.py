"""Standards-oriented OAuth authorization-code + PKCE helper for a registered client.

Requires an external, trusted authorization server that advertises S256 support.
Demo signer is deliberately NOT a substitute for this flow.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qs

import httpx


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def authorize_url(endpoint: str, *, client_id: str, redirect_uri: str, scopes: list[str],
                  resource: str, challenge: str, state: str) -> str:
    if urlsplit(endpoint).scheme != "https":
        raise ValueError("Authorization server must use HTTPS")
    qs = urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
                    "scope": " ".join(scopes), "state": state, "code_challenge_method": "S256",
                    "code_challenge": challenge, "resource": resource})
    return endpoint + ("&" if "?" in endpoint else "?") + qs


def exchange_code(token_endpoint: str, *, code: str, verifier: str, client_id: str,
                  redirect_uri: str, resource: str, http: httpx.Client | None = None) -> str:
    if urlsplit(token_endpoint).scheme != "https":
        raise ValueError("Token endpoint must use HTTPS")
    req = http or httpx.Client(timeout=15)
    try:
        resp = req.post(token_endpoint, data={"grant_type": "authorization_code", "client_id": client_id,
                                             "code": code, "code_verifier": verifier,
                                             "redirect_uri": redirect_uri, "resource": resource})
        resp.raise_for_status()
        result = resp.json()
        if result.get("token_type", "").lower() != "bearer" or not isinstance(result.get("access_token"), str):
            raise ValueError("Authorization server did not return a bearer access token")
        return result["access_token"]
    finally:
        if http is None:
            req.close()


def validate_metadata(meta: dict, expected_issuer: str) -> None:
    if meta.get("issuer") != expected_issuer:
        raise ValueError("Issuer metadata mismatch")
    if "S256" not in meta.get("code_challenge_methods_supported", []):
        raise ValueError("Authorization server did not advertise PKCE S256")
    for endpoint_name in ("authorization_endpoint", "token_endpoint"):
        if not isinstance(meta.get(endpoint_name), str) or not meta[endpoint_name].startswith("https://"):
            raise ValueError(f"Invalid or insecure {endpoint_name}")
