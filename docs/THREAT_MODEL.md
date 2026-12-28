# AI Agent and MCP threat model

**Scope:** Personal lab with synthetic personnel, documents, tenants and requests. Adversaries may control prompts, document content, tool arguments, stolen/forged JWTs, and unauthenticated HTTP requests. Adversaries cannot obtain the locally generated signing private key or rewrite all server code under this model.

| Attack | Primary boundary | Proof / test |
| --- | --- | --- |
| Missing or invalid OAuth bearer | 401 + protected resource metadata | `test_unauthenticated_401_and_metadata`, signature tests |
| JWT algorithm confusion / forged signature | RS256-only allowlist; verify public key | `test_unsigned_token`, `test_wrong_signing_key` |
| Expired, future, wrong issuer or wrong audience | `exp`, `nbf`, `iss`, `aud` checks | `test_expired_token`, `test_not_before_future`, `test_invalid_issuer`, `test_wrong_audience` |
| Agent uses another tool without permission | Server-level scope + role checks | `test_user_cannot_grant_themselves_approval_scope` |
| Agent inserts forged tenant/groups into arguments | Strict input schema; only signed principal used | `test_cannot_override_principal_with_args` |
| Tenant breakout / inappropriate document read | Tenant + group filter before retrieval | `test_tenant_isolation`, `test_group_acl_enforced` |
| Prompt injection embedded in retrieved document | No code execution of document text; tool allowlist + server policy | `test_injection_in_document_is_data_only`, `test_agent_allowlist_even_if_mcp_tool_available` |
| Self-approval or unauthorized approval | Approver role/scope + different authenticated subject | `test_end_to_end_separation_of_duties` |
| Repeat elevated action | State machine requires approved then executed exactly once | `test_end_to_end_separation_of_duties` |
| Cross-tenant approval | Tenant on both requester and approver | `test_cross_tenant_approval_denied` |
| Attacker tampers with one audit event | Hash-chain verifier detects simple mutation | `test_audit_chain_detects_casual_mutation` |
| DNS rebinding / browser-based localhost calls | Loopback binding, explicit `Origin`, host validation | `test_wrong_origin`, `test_valid_origin` |
| OAuth authorization code interception | Optional PKCE S256 + `state` + short-lived loopback callback | `test_pkce_*` (unit tests only) |

## Deliberately out of scope

- Full OAuth authorization server operation (use a real IdP), client registration lifecycle, PAR/JAR/DPoP, refresh-token management, provider consent UX.
- Production prompt-injection benchmark or universal protection: deterministic mock document and model allowlist test do **not** prove model immunity.
- Cryptographic log anchoring, append-only external storage, SOC monitoring, alerting, distributed locks, high availability, observability and rate limiting.
- Actual provisioning against Entra, Okta, CyberArk or any enterprise system.
- Production deployment approval, penetration test, or security compliance attestation.

## Risk acceptance for portfolio use

Only use fake data. Run on loopback. Do not expose demo mode to the internet. No real OAuth credentials, personal records, employer data, or customer content should be pasted into the lab. Public publication should only include tracked source and docs, never `.local`, `.env`, tokens or log files.
