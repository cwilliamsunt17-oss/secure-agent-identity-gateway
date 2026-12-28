"""Run an authenticated MCP walkthrough against a running local gateway."""
import argparse
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_gateway.client import MCPClient
from agent_gateway.config import Settings
from agent_gateway.demo_identity import mint_demo_token

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:8000/mcp")
    args = p.parse_args()
    settings = Settings.from_env()
    alice = MCPClient(args.url, mint_demo_token(settings, "alice"))
    bob = MCPClient(args.url, mint_demo_token(settings, "bob"))
    carol = MCPClient(args.url, mint_demo_token(settings, "carol"))
    mallory = MCPClient(args.url, mint_demo_token(settings, "mallory"))
    print("1. Authenticated Alice tool list:", [t["name"] for t in alice.tools()])
    print("2. Search tenant-scoped Engineering docs:")
    print(json.dumps(alice.invoke("search_documents", {"query": "engineering"}), indent=2))
    print("3. South-tenant Mallory cannot see North Engineering docs:")
    print(json.dumps(mallory.invoke("search_documents", {"query": "engineering"}), indent=2))
    requested = alice.invoke("request_privileged_access", {"resource": "finance.read", "justification": "Synthetic incident review requires read-only temporary access"})
    rid = requested["request_id"]
    print("4. Alice creates a pending request:", requested)
    print("5. Bob, a distinct approver, approves:", bob.invoke("approve_privileged_access", {"request_id": rid, "decision": "approve"}))
    print("6. Carol, a distinct operator, performs a synthetic execution:", carol.invoke("execute_approved_access", {"request_id": rid}))
    print("7. No real accounts, systems, or credentials were modified.")
