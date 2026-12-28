"""2026-07-28 MCP Streamable HTTP subset: JSON tools, auth, policy & audit.

Deliberately scoped to tools/list + tools/call: not a full general-purpose MCP SDK.
"""
from __future__ import annotations

import json
import os
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from jwt import InvalidTokenError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import Settings
from .crypto import Principal, TokenVerifier
from .storage import Store
from .tools import Denied, execute_tool, visible_tools

MCP_VERSION = "2026-07-28"
SERVER_INFO = {"name": "secure-agent-identity-gateway", "version": "1.0.0"}
META = {"io.modelcontextprotocol/serverInfo": SERVER_INFO}
ALL_SCOPES = ["docs:read", "access:list", "access:request", "access:approve", "access:execute"]


def response_error(req_id: Any, code: int, message: str, status: int = 400, *, headers=None):
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}, status_code=status, headers=headers)


def create_app(settings: Settings | None = None, *, verifier: TokenVerifier | None = None,
               store: Store | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.validate()
    verifier = verifier or TokenVerifier(settings)
    store = store or Store(settings.db_path)

    app = FastAPI(title="Secure Agent Identity Gateway", docs_url=None, redoc_url=None,
                  openapi_url=None)
    # Proxy/host policies must be reviewed before any internet deployment.
    hosts = ["127.0.0.1", "localhost", "testserver"] if settings.mode == "demo" else [
        __import__("urllib.parse", fromlist=["urlparse"]).urlparse(settings.public_base).hostname
    ]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)
    app.state.store = store
    app.state.settings = settings

    @app.middleware("http")
    async def prevent_sensitive_caching(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/health")
    def health():
        return {"status": "ok", "service": SERVER_INFO["name"], "mode": settings.mode}

    @app.get("/.well-known/oauth-protected-resource")
    @app.get("/.well-known/oauth-protected-resource/mcp")
    def metadata():
        return {"resource": settings.mcp_resource, "authorization_servers": [settings.issuer],
                "bearer_methods_supported": ["header"], "scopes_supported": ALL_SCOPES}

    def bearer_challenge(error: str | None = None, scope: str | None = None) -> str:
        parts = [f'Bearer realm="mcp"', f'resource_metadata="{settings.metadata_url}"']
        if error:
            parts.append(f'error="{error}"')
        if scope:
            parts.append(f'scope="{scope}"')
        return ", ".join(parts)

    @app.post("/mcp")
    async def mcp(request: Request):
        origin = request.headers.get("origin")
        if origin is not None and origin not in settings.allowed_origins:
            return response_error(None, -32003, "origin_not_allowed", 403)
        if request.query_params.get("access_token") or request.query_params.get("token"):
            return response_error(None, -32001, "tokens_in_query_disallowed", 401,
                                  headers={"WWW-Authenticate": bearer_challenge("invalid_token")})
        if "application/json" not in request.headers.get("content-type", ""):
            return response_error(None, -32600, "expected_application_json", 415)
        accept = request.headers.get("accept", "")
        if not all(part in accept for part in ("application/json", "text/event-stream")):
            return response_error(None, -32600, "required_accept_types_missing", 406)
        if request.headers.get("mcp-protocol-version") != MCP_VERSION:
            return response_error(None, -32600, "unsupported_protocol_version", 400)
        length_header = request.headers.get("content-length")
        if length_header is not None:
            try:
                length = int(length_header)
            except ValueError:
                return response_error(None, -32600, "invalid_content_length", 400)
            if length < 0:
                return response_error(None, -32600, "invalid_content_length", 400)
            if length > 16384:
                return response_error(None, -32600, "request_too_large", 413)
        # Bound memory even when clients omit Content-Length or use chunked bodies.
        data = bytearray()
        async for chunk in request.stream():
            data.extend(chunk)
            if len(data) > 16384:
                return response_error(None, -32600, "request_too_large", 413)
        raw = bytes(data)
        try:
            msg = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return response_error(None, -32700, "parse_error")
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "id" not in msg:
            return response_error(None, -32600, "invalid_request")
        req_id = msg["id"]
        if not isinstance(req_id, (int, str)) or isinstance(req_id, bool):
            return response_error(None, -32600, "invalid_request_id")
        method = msg.get("method")
        params = msg.get("params", {})
        if not isinstance(params, dict) or not isinstance(method, str):
            return response_error(req_id, -32600, "invalid_request")
        meta = params.get("_meta")
        if not isinstance(meta, dict) or meta.get("io.modelcontextprotocol/protocolVersion") != MCP_VERSION:
            return response_error(req_id, -32600, "protocol_metadata_mismatch")
        if not isinstance(meta.get("io.modelcontextprotocol/clientCapabilities"), dict):
            return response_error(req_id, -32600, "client_capabilities_missing")
        info = meta.get("io.modelcontextprotocol/clientInfo")
        if not isinstance(info, dict) or not isinstance(info.get("name"), str) or not isinstance(info.get("version"), str):
            return response_error(req_id, -32600, "client_info_missing")
        if request.headers.get("mcp-method") != method:
            return response_error(req_id, -32600, "method_header_mismatch")
        if method == "tools/call":
            if not isinstance(params.get("name"), str) or request.headers.get("mcp-name") != params["name"]:
                return response_error(req_id, -32600, "name_header_mismatch")
        if method not in ("tools/list", "tools/call"):
            return response_error(req_id, -32601, "method_not_found", 404)
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or auth.count(" ") != 1:
            return response_error(req_id, -32001, "authorization_required", 401,
                                  headers={"WWW-Authenticate": bearer_challenge()})
        try:
            principal: Principal = verifier.verify(auth[7:])
        except InvalidTokenError:
            return response_error(req_id, -32001, "invalid_token", 401,
                                  headers={"WWW-Authenticate": bearer_challenge("invalid_token")})
        if method == "tools/list":
            if set(params) - {"_meta"}:
                return response_error(req_id, -32602, "unsupported_list_parameters")
            return JSONResponse({"jsonrpc": "2.0", "id": req_id,
                                 "result": {"resultType": "complete", "tools": visible_tools(principal),
                                            "_meta": META}})
        args = params.get("arguments", {})
        if not isinstance(args, dict):
            return response_error(req_id, -32602, "invalid_arguments")
        if set(params) - {"_meta", "name", "arguments"}:
            return response_error(req_id, -32602, "unexpected_parameters")
        try:
            result = execute_tool(principal, params["name"], args, store)
        except Denied as denied:
            headers = {"WWW-Authenticate": bearer_challenge("insufficient_scope")} if denied.status == 403 and denied.code == "insufficient_scope_or_role" else None
            return response_error(req_id, -32003, denied.code, denied.status, headers=headers)
        result["_meta"] = META
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": result})

    @app.get("/mcp")
    def mcp_get():
        return Response(status_code=405, headers={"Allow": "POST"})

    return app


def main() -> None:
    import uvicorn
    settings = Settings.from_env()
    if settings.mode == "demo" and not os.path.exists(settings.demo_key_path):
        raise SystemExit("Demo key missing. Run: python scripts/setup_demo.py")
    # Safe-by-default: this CLI NEVER starts a public network listener.
    # External ingress requires a separate, reviewed deployment procedure.
    uvicorn.run(create_app(settings), host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
