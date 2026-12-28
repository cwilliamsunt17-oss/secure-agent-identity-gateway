# Known limitations (important)

1. **MCP protocol subset:** Implements the stateless 2026-07-28 JSON-RPC tools listing/calling path with required headers and metadata. It does not implement every MCP feature: no resources, prompts, sampling, elicitation, streaming responses, subscriptions, tool pagination, or MRTR. No claim of full conformance certification.
2. **Identity provider:** Local demo tokens are minted by a development utility, not an OAuth Authorization Server. External OAuth authorization-code + PKCE and external JWKS verification are implemented but have not been integrated and manually validated with an actual identity provider. No public client registration is performed.
3. **LLM:** Optional real agent can call a model API with user-supplied key; it was not invoked against the live API during original verification. No claim of prompt-injection immunity. Server-side permission checks are the actual security boundary.
4. **Access writes:** Approval and execution only update synthetic SQLite records. No real Microsoft Entra ID / Okta / CyberArk / Delinea changes occur. Not a JIT access provisioning platform.
5. **Database and audit:** Single-process SQLite; no durable transaction isolation across replicas, production schema migrations, external SIEM integration, retention schedules, anchoring, or immutable storage. A DB admin with total control can recompute the audit hash chain.
6. **Deployments:** No hosted service, TLS ingress, CSP, external penetration test, SLA, rotation service, replay proof-of-possession, rate limit, distributed telemetry, or real user login UX.
7. **Claims mapping:** External mode currently requires delegated scopes. Entra role/group overage, custom API scopes, multitenant guest access, Conditional Access, app-only principals, token version differences, and multi-issuer policies need extra mapping and tests.
8. **Security maintenance:** Dependency versions are bounded, not fully lockfile pinned. Re-run tests, vulnerability scans and dependency review before publishing or extending.
9. **Experience attribution:** This is a personal portfolio prototype created with AI assistance, not past employment or evidence of having operated production AI systems.

## Production hardening roadmap

- Replace hand-built subset with a fully tested official MCP SDK when appropriate for the target protocol revision and confirm interoperability with independent MCP clients.
- Connect a real provider (Entra, Keycloak/Auth0) in a test tenant and validate PKCE, audience, scopes, rotation, role and group overage, consent, guest identities, and logout/revocation.
- Add a distinct policy engine (OPA/Cedar), policy versioning, approval expiry, JIT time windows and secure audit trail.
- Replace SQLite with transactional database, idempotency keys, structured audit export and immutable event storage.
- Add API gateway, WAF/rate limits, production TLS, observability and secrets management.
- Conduct threat modeling, external penetration tests and live model prompt-injection evaluations before production use.

8. **Account safety and remote deployment:** This project has no LinkedIn/GitHub/employer integrations and is not a public service. Even in external-IdP mode the bundled CLI binds loopback; a real internet-facing deployment needs a separately reviewed configuration, egress policies, hardening, monitoring, token renewal and revocation strategies, penetration testing, and an independent security assessment. No guarantee of 100% safety is possible.
9. **AI prompt and tool data:** The optional LLM client sends the supplied question and permitted synthetic tool results to the configured model vendor; keep it off unless you consciously consent to those disclosures. This lab does not guarantee detection of all adversarial prompts.
