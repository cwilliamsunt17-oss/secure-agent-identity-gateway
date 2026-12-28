from __future__ import annotations

import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_gateway.config import Settings
from agent_gateway.crypto import TokenVerifier, generate_demo_key
from agent_gateway.demo_identity import mint_demo_token
from agent_gateway.server import create_app
from agent_gateway.storage import Store


@pytest.fixture
def settings(tmp_path):
    settings = Settings(db_path=":memory:", demo_key_path=str(tmp_path / "private.pem"))
    generate_demo_key(settings.demo_key_path)
    return settings


@pytest.fixture
def store():
    return Store(":memory:")


@pytest.fixture
def client(settings, store):
    with TestClient(create_app(settings, verifier=TokenVerifier(settings), store=store)) as c:
        yield c


def token(settings, user="alice", **kwargs):
    return mint_demo_token(settings, user)


def rpc(client, token=None, *, method="tools/list", name=None, args=None, origin=None, headers=None, body=None):
    if body is None:
        params = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "1.0.0"},
                            "io.modelcontextprotocol/clientCapabilities": {}}}
        if name is not None:
            params.update({"name": name, "arguments": args or {}})
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
         "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
    if name is not None:
        h["Mcp-Name"] = name
    if token:
        h["Authorization"] = f"Bearer {token}"
    if origin:
        h["Origin"] = origin
    if headers:
        h.update(headers)
    return client.post("/mcp", headers=h, json=body)
