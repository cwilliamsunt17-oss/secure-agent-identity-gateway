"""Minimal stateless MCP client for the supported tools subset."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit
import httpx

from .server import MCP_VERSION


class MCPClient:
    def __init__(self, endpoint: str, token: str, *, http: httpx.Client | None = None):
        parsed = urlsplit(endpoint)
        # Never send a bearer token to a non-loopback plaintext endpoint.
        if (parsed.scheme != "https" and
                not (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"))):
            raise ValueError("MCP endpoint must use HTTPS or an explicit loopback HTTP address")
        if parsed.username or parsed.password or parsed.fragment or parsed.query or parsed.path != "/mcp":
            raise ValueError("MCP endpoint must be a canonical /mcp URL without credentials, query or fragment")
        self.endpoint = endpoint
        self.token = token
        self.http = http or httpx.Client(timeout=8)
        self.counter = 0

    def call(self, method: str, *, name: str | None = None, arguments: dict | None = None) -> dict:
        self.counter += 1
        params: dict[str, Any] = {"_meta": {
            "io.modelcontextprotocol/protocolVersion": MCP_VERSION,
            "io.modelcontextprotocol/clientInfo": {"name": "portfolio-demo-agent", "version": "1.0.0"},
            "io.modelcontextprotocol/clientCapabilities": {},
        }}
        if name is not None:
            params["name"] = name
            params["arguments"] = arguments or {}
        headers = {"Authorization": f"Bearer {self.token}", "MCP-Protocol-Version": MCP_VERSION,
                   "Mcp-Method": method, "Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json"}
        if name is not None:
            headers["Mcp-Name"] = name
        resp = self.http.post(self.endpoint, json={"jsonrpc": "2.0", "id": self.counter,
                                                   "method": method, "params": params}, headers=headers)
        resp.raise_for_status()
        body = resp.json()
        if "error" in body:
            raise RuntimeError(body["error"]["message"])
        return body["result"]

    def tools(self) -> list[dict]:
        return self.call("tools/list")["tools"]

    def invoke(self, name: str, arguments: dict) -> dict:
        return self.call("tools/call", name=name, arguments=arguments)["structuredContent"]
