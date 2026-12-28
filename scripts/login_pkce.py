"""Optional external IdP OAuth2 authorization-code + PKCE, registered public client.

DO NOT call with a client secret. Tokens remain in memory only. This requires a
real provider with RFC 8414 metadata, S256, and registered loopback redirect.
"""
from __future__ import annotations

import argparse
import secrets
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import httpx
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_gateway.client import MCPClient
from agent_gateway.pkce import pkce_pair, authorize_url, exchange_code, validate_metadata


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--issuer", required=True, help="Exact HTTPS issuer URL")
    p.add_argument("--client-id", required=True, help="Registered public OAuth client")
    p.add_argument("--scopes", required=True, nargs="+", help="Delegated API scopes")
    p.add_argument("--resource", required=True, help="Canonical MCP resource URL (resource indicator)")
    p.add_argument("--metadata-url", required=True, help="Trusted HTTPS RFC 8414 metadata URL")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args()
    if not args.issuer.startswith("https://") or not args.metadata_url.startswith("https://"):
        raise SystemExit("HTTPS issuer + metadata required")
    if not (1024 <= args.port <= 65535):
        raise SystemExit("Loopback port must be between 1024 and 65535")
    if not args.resource.startswith("https://"):
        raise SystemExit("External MCP resource must use HTTPS")
    redirect = f"http://127.0.0.1:{args.port}/callback"
    with httpx.Client(timeout=10, follow_redirects=False) as http:
        r = http.get(args.metadata_url)
        r.raise_for_status()
        metadata = r.json()
    validate_metadata(metadata, args.issuer)
    verifier, challenge = pkce_pair()
    expected_state = secrets.token_urlsafe(32)
    outcome: dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            if parsed.path != "/callback" or params.get("state", [None])[0] != expected_state:
                self.send_error(400, "Invalid redirect or state")
                return
            if params.get("error"):
                outcome["error"] = "Authorization rejected"
            elif len(params.get("code", [])) == 1:
                outcome["code"] = params["code"][0]
            else:
                outcome["error"] = "Authorization code missing"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Authorization result received. Return to your terminal.")
        def log_message(self, fmt, *args):
            pass  # Prevent query strings/auth codes from appearing in logs.

    with HTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.timeout = 120
        url = authorize_url(metadata["authorization_endpoint"], client_id=args.client_id,
                            redirect_uri=redirect, scopes=args.scopes, resource=args.resource,
                            challenge=challenge, state=expected_state)
        print("Opening identity provider login. No tokens will be printed or persisted.")
        webbrowser.open(url)
        # One local callback at a time, timeout guards non-responsive browsers.
        server.handle_request()
    if "code" not in outcome:
        raise SystemExit(outcome.get("error", "No callback received"))
    access_token = exchange_code(metadata["token_endpoint"], code=outcome["code"], verifier=verifier,
                                 client_id=args.client_id, redirect_uri=redirect, resource=args.resource)
    client = MCPClient(args.resource, access_token)
    print("Authenticated MCP tools:", [x["name"] for x in client.tools()])


if __name__ == "__main__":
    main()
