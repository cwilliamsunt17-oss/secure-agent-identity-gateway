"""Additional regressions for personal data isolation and local-only defaults."""
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from agent_gateway.client import MCPClient
from agent_gateway.config import Settings
from agent_gateway.crypto import generate_demo_key
from agent_gateway.server import create_app
from agent_gateway.storage import Store
from conftest import rpc, token


@pytest.mark.parametrize("endpoint", [
    "http://example.com/mcp", "http://169.254.169.254/mcp",
    "file:///etc/passwd", "http://localhost:8000/mcp?access_token=x",
    "https://user:pass@example.com/mcp", "https://example.com/other",
])
def test_client_never_sends_token_to_insecure_endpoint(endpoint):
    with pytest.raises(ValueError):
        MCPClient(endpoint, "synthetic-token")


def test_client_allows_secure_or_loopback_endpoint():
    MCPClient("https://example.com/mcp", "synthetic-token")
    MCPClient("http://127.0.0.1:8000/mcp", "synthetic-token")


def test_demo_private_key_has_restrictive_permissions(tmp_path):
    key = tmp_path / ".local" / "issuer_private.pem"
    generate_demo_key(str(key))
    assert key.stat().st_mode & 0o077 == 0
    assert key.parent.stat().st_mode & 0o077 == 0


def test_storage_file_permissions(tmp_path):
    db = tmp_path / ".local" / "app.db"
    Store(str(db))
    assert db.stat().st_mode & 0o077 == 0
    assert db.parent.stat().st_mode & 0o077 == 0


def test_sensitive_responses_are_not_cached(client, settings):
    response = rpc(client, token(settings))
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_bad_content_length_returns_client_error(client, settings):
    # Explicitly malformed content lengths must not trigger an uncaught error.
    response = rpc(client, token(settings), headers={"Content-Length": "broken"})
    assert response.status_code < 500


def test_server_cli_always_listens_on_loopback(monkeypatch, tmp_path):
    import agent_gateway.server as server
    from agent_gateway.config import Settings
    s = Settings(mode="external", issuer="https://idp.example.com", audience="api://agent",
                 public_base="https://gateway.example.com", jwks_url="https://idp.example.com/jwks")
    monkeypatch.setattr(server.Settings, "from_env", lambda: s)
    with patch("uvicorn.run") as run, patch.object(server, "create_app", return_value="app"):
        server.main()
    assert run.call_args.kwargs["host"] == "127.0.0.1"
