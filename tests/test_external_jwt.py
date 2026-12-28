"""Provider-shaped, signed OAuth access tokens without connecting to a live provider."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import jwt
from agent_gateway.config import Settings
from agent_gateway.crypto import TokenVerifier, demo_public_pem


def test_external_provider_shape_uses_scp_tid_without_token_use(settings):
    external = Settings(mode="external", issuer="https://login.example.test/tenant/v2.0",
                        audience="api://portfolio-mcp", public_base="https://mcp.example.test",
                        jwks_url="https://login.example.test/tenant/discovery/keys",
                        db_path=":memory:")
    external.validate()
    verifier = TokenVerifier(external)
    verifier.jwks = SimpleNamespace(get_signing_key_from_jwt=lambda raw: SimpleNamespace(key=demo_public_pem(settings.demo_key_path)))
    now = datetime.now(timezone.utc)
    claims = {"sub": "oid-example", "tid": "north", "scp": "docs:read access:list",
              "roles": ["employee"], "groups": ["engineering"],
              "iss": external.issuer, "aud": external.audience,
              "iat": now, "nbf": now, "exp": now + timedelta(minutes=5)}
    raw = jwt.encode(claims, Path(settings.demo_key_path).read_bytes(), algorithm="RS256", headers={"kid": "issuer-key"})
    p = verifier.verify(raw)
    assert p.tenant == "north"
    assert "docs:read" in p.scopes
    assert p.subject == "oid-example"
