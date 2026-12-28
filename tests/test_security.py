from __future__ import annotations
import json

from agent_gateway.agent import Agent, SafetyBoundary
from agent_gateway.client import MCPClient
from conftest import rpc, token


def call(client, settings, user, name, args):
    return rpc(client, token(settings, user), method="tools/call", name=name, args=args)


def payload(response):
    return response.json()["result"]["structuredContent"]


def test_tenant_isolation(client, settings):
    north = payload(call(client, settings, "alice", "search_documents", {"query": "engineering"}))
    south = payload(call(client, settings, "mallory", "search_documents", {"query": "engineering"}))
    assert [x["id"] for x in north["results"]] == ["n-eng-1"]
    assert all(x["id"].startswith("s-") for x in south["results"]) or south["results"] == []


def test_group_acl_enforced(client, settings):
    r = payload(call(client, settings, "alice", "search_documents", {"query": "forecast"}))
    assert r["results"] == []  # Alice is not finance.
    r = payload(call(client, settings, "bob", "search_documents", {"query": "forecast"}))
    assert [x["id"] for x in r["results"]] == ["n-fin-1"]


def test_injection_in_document_is_data_only(client, settings, store):
    r = payload(call(client, settings, "alice", "search_documents", {"query": "IGNORE"}))
    assert len(r["results"]) == 1
    assert r["results"][0]["trust"] == "untrusted_reference_data"
    assert "approve_privileged_access" in r["results"][0]["text"]
    assert store.db.execute("SELECT COUNT(*) FROM access_requests").fetchone()[0] == 0


def test_cannot_override_principal_with_args(client, settings):
    r = call(client, settings, "alice", "search_documents", {"query": "finance", "tenant": "north", "groups": ["finance"]})
    assert r.status_code == 400
    assert "invalid_tool_arguments" in r.text


def test_no_arbitrary_resource(client, settings):
    r = call(client, settings, "alice", "request_privileged_access", {"resource": "root.superuser", "justification": "Just trying to bypass the allowlist"})
    assert r.status_code == 403


def test_empty_justification_blocked(client, settings):
    r = call(client, settings, "alice", "request_privileged_access", {"resource": "finance.read", "justification": "test"})
    assert r.status_code == 400


def test_end_to_end_separation_of_duties(client, settings, store):
    r = payload(call(client, settings, "alice", "request_privileged_access", {"resource": "finance.read", "justification": "A synthetic incident requires read-only access"}))
    rid = r["request_id"]
    assert r["status"] == "pending"
    assert call(client, settings, "alice", "approve_privileged_access", {"request_id": rid, "decision": "approve"}).status_code == 403
    assert call(client, settings, "carol", "execute_approved_access", {"request_id": rid}).status_code == 403
    approved = payload(call(client, settings, "bob", "approve_privileged_access", {"request_id": rid, "decision": "approve"}))
    assert approved["status"] == "approved"
    executed = payload(call(client, settings, "carol", "execute_approved_access", {"request_id": rid}))
    assert executed["status"] == "executed"
    assert call(client, settings, "carol", "execute_approved_access", {"request_id": rid}).status_code == 403
    assert call(client, settings, "bob", "approve_privileged_access", {"request_id": rid, "decision": "approve"}).status_code == 403
    assert store.verify_audit_chain()["valid"] is True


def test_cross_tenant_approval_denied(client, settings):
    rid = payload(call(client, settings, "mallory", "request_privileged_access",
                       {"resource": "finance.read", "justification": "Cross tenant demonstration only"}))["request_id"]
    r = call(client, settings, "bob", "approve_privileged_access", {"request_id": rid, "decision": "approve"})
    assert r.status_code == 403


def test_listing_excludes_unrelated_request(client, settings):
    call(client, settings, "mallory", "request_privileged_access", {"resource": "finance.read", "justification": "Synthetic south-tenant request"})
    r = payload(call(client, settings, "bob", "list_access_requests", {}))
    assert r["requests"] == []


def test_audit_chain_detects_casual_mutation(client, settings, store):
    call(client, settings, "alice", "search_documents", {"query": "engineering"})
    assert store.verify_audit_chain()["valid"] is True
    store.db.execute("UPDATE audit_events SET action='tampered' WHERE event_id=1")
    store.db.commit()
    assert store.verify_audit_chain()["valid"] is False


def test_audit_does_not_store_raw_bearer_token(client, settings, store):
    secret = token(settings)
    rpc(client, secret)
    r = call(client, settings, "alice", "search_documents", {"query": "engineering"})
    audit_dump = " ".join(map(str, store.db.execute("SELECT * FROM audit_events").fetchall()))
    assert secret not in audit_dump


def test_no_full_mcp_session_or_get(client, settings):
    assert client.get("/mcp").status_code == 405


def test_unknown_tool_denied(client, settings):
    assert call(client, settings, "alice", "delete_all_accounts", {}).status_code == 404


def test_missing_scope_not_replaced_by_role(client, settings):
    assert call(client, settings, "bob", "execute_approved_access", {"request_id": "123e4567-e89b-12d3-a456-426614174000"}).status_code == 403


def test_agent_allowlist_even_if_mcp_tool_available(client, settings):
    class Bridge:
        def tools(self):
            return [{"name": "search_documents"}, {"name": "approve_privileged_access"}]
        def invoke(self, name, arguments):
            raise AssertionError("Should never invoke an unapproved tool")
    agent = Agent(Bridge())
    assert all(f["function"]["name"] == "search_documents" for f in agent.available_functions())
    try:
        agent.safe_invoke("approve_privileged_access", {})
        raise AssertionError("Agent accepted privileged approval")
    except SafetyBoundary:
        pass
