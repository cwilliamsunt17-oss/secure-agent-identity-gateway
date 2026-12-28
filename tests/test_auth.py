from __future__ import annotations
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from agent_gateway.crypto import DEMO_KID, TokenVerifier
from agent_gateway.demo_identity import PERSONAS
from conftest import rpc, token


def altered(settings, **edits):
    now = datetime.now(timezone.utc)
    claims = {"sub": "alice", "tenant": "north", "scope": PERSONAS["alice"]["scope"],
              "groups": ["engineering"], "roles": ["employee"], "azp": "test",
              "iss": settings.issuer, "aud": settings.audience, "iat": now,
              "nbf": now, "exp": now + timedelta(minutes=5), "token_use": "access"}
    claims.update(edits)
    return jwt.encode(claims, Path(settings.demo_key_path).read_bytes(), algorithm="RS256", headers={"kid": DEMO_KID})


def test_unauthenticated_401_and_metadata(client, settings):
    result = rpc(client)
    assert result.status_code == 401
    assert "resource_metadata" in result.headers["WWW-Authenticate"]
    meta = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert meta["resource"] == settings.audience
    assert meta["authorization_servers"] == [settings.issuer]


def test_valid_token_and_scope_filtered_tools(client, settings):
    result = rpc(client, token(settings))
    assert result.status_code == 200
    names = {t["name"] for t in result.json()["result"]["tools"]}
    assert "search_documents" in names
    assert "approve_privileged_access" not in names
    assert "execute_approved_access" not in names


def test_invalid_issuer(client, settings):
    assert rpc(client, altered(settings, iss="https://attacker.example")).status_code == 401


def test_wrong_audience(client, settings):
    assert rpc(client, altered(settings, aud="http://evil.local/mcp")).status_code == 401


def test_expired_token(client, settings):
    past = datetime.now(timezone.utc) - timedelta(minutes=3)
    assert rpc(client, altered(settings, iat=past, nbf=past, exp=past + timedelta(seconds=5))).status_code == 401


def test_not_before_future(client, settings):
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    assert rpc(client, altered(settings, nbf=future)).status_code == 401


def test_non_access_token(client, settings):
    assert rpc(client, altered(settings, token_use="id")).status_code == 401


def test_wrong_signing_key(client, settings):
    rogue = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    claims = jwt.decode(altered(settings), options={"verify_signature": False})
    fake = jwt.encode(claims, rogue, algorithm="RS256", headers={"kid": DEMO_KID})
    assert rpc(client, fake).status_code == 401


def test_unsigned_token(client, settings):
    claims = jwt.decode(altered(settings), options={"verify_signature": False})
    fake = jwt.encode(claims, key="", algorithm="none", headers={"kid": DEMO_KID})
    assert rpc(client, fake).status_code == 401


def test_tampered_payload(client, settings):
    raw = altered(settings)
    parts = raw.split(".")
    parts[1] = parts[1][:-2] + "aa"
    assert rpc(client, ".".join(parts)).status_code == 401


def test_token_query_forbidden(client, settings):
    assert client.post("/mcp?access_token=stolen", headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json", "MCP-Protocol-Version": "2026-07-28"}, json={}).status_code == 401


def test_wrong_origin(client, settings):
    assert rpc(client, token(settings), origin="https://evil.example").status_code == 403


def test_valid_origin(client, settings):
    assert rpc(client, token(settings), origin="http://localhost:8000").status_code == 200


def test_protocol_header_mismatch(client, settings):
    assert rpc(client, token(settings), headers={"MCP-Protocol-Version": "2025-11-25"}).status_code == 400


def test_method_header_mismatch(client, settings):
    assert rpc(client, token(settings), headers={"Mcp-Method": "tools/call"}).status_code == 400


def test_name_header_mismatch(client, settings):
    assert rpc(client, token(settings), method="tools/call", name="search_documents", args={"query": "engineering"}, headers={"Mcp-Name": "approve_privileged_access"}).status_code == 400


def test_user_cannot_grant_themselves_approval_scope(client, settings):
    res = rpc(client, token(settings), method="tools/call", name="approve_privileged_access",
              args={"request_id": "123e4567-e89b-12d3-a456-426614174000", "decision": "approve"})
    assert res.status_code == 403
    assert res.json()["error"]["message"] == "insufficient_scope_or_role"


def test_auth_header_no_bearer(client):
    assert rpc(client, headers={"Authorization": "Basic x"}).status_code == 401


def test_jwks_documentation_is_local_test_only(settings):
    verifier = TokenVerifier(settings)
    assert verifier.verify(token(settings)).subject == "alice"
