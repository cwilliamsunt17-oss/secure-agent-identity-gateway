# Security test evidence — December 28, 2026

Test command: `python -m pytest -q` from repository root with Python 3.13.

Verified result in the authoring environment:

```text
..........................................                               [100%]
54 passed
```

A second live integration run started a local Uvicorn server and completed the real `POST /mcp` walkthrough:

- Alice could enumerate only her permitted tools and read the synthetic Engineering document.
- Mallory (different tenant) could not retrieve Alice's document.
- Alice submitted a pending privileged-access request; no privileged access was granted.
- Bob (a separate approver) approved it.
- Carol (a distinct operator) recorded simulated execution, with no real access modification.

### Tested categories

| Test file | Verifies |
| --- | --- |
| `tests/test_auth.py` | Bearer challenges, protected-resource metadata, RSA signature, issuer/audience, validity timestamps, token type, tampering, request headers, origin restrictions, role/scope denial |
| `tests/test_security.py` | Per-tool permission, tenant/group ACL, prompt-injection data isolation, input-schema validation, access workflow separation of duties, cross-tenant approvals, replay denial, audit hash mutation, agent allowlist |
| `tests/test_pkce.py` | S256 generation, OAuth resource indicator and state, issuer metadata, token exchange parameters, insecure endpoint refusal |
| `tests/test_agent_llm.py` | Simulated LLM tool calling, per-agent allowlist, denial of hidden approval requests |
| `tests/test_external_jwt.py` | Signed external-provider-shaped access tokens, delegated `scp`, tenant `tid` without a nonstandard `token_use` claim |

### Not tested end-to-end

- Live OpenAI API call (requires the user's own API key and incurs potential charges).
- Live Entra or Keycloak authorization-code login; unit-tested helpers are present, but no real client or tenant credentials were connected.
- Comprehensive MCP SDK client compatibility test; only the supported stateless tools protocol subset and bundled client were exercised.
- A real enterprise identity, group synchronization, secrets vault, or audit platform.
- Internet-facing deployment, TLS termination, operational resilience, or external penetration testing.

The evidence supports a working **portfolio demo**, not a claim of production readiness.

| `tests/test_hardening.py` | Local-only server binding, secure token transport, owner-only file permissions, safe response headers and request handling |
