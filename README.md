# Secure Agent Identity Gateway

### OAuth-protected MCP tools • Least-privilege authorization • Human approvals • AI-agent security testing

**A runnable, synthetic-data security engineering portfolio lab.** It demonstrates how an AI agent can interact with enterprise-style tools without giving a model authority to authenticate itself, authorize its own actions, cross tenant boundaries, or approve privileged access changes.

> **Status:** Functional local lab, not a production deployment. Tested on Python 3.13 with 54 automated checks and a live HTTP walkthrough (December 28, 2026). No employer systems, customer data, real accounts, or production credentials. The optional live LLM and external identity-provider paths are provided for further integration, not claimed as independently exercised end-to-end.

## Security architecture

```mermaid
flowchart LR
    U[Human user] --> C[Agent / MCP client]
    AS[External OAuth authorization server or local demo token issuer] -->|Scoped signed JWT| C
    C -->|MCP Streamable HTTP + Bearer token| R[Protected MCP gateway]
    R --> V[RS256 signature / issuer / audience / time checks]
    V --> P[Per-tool scopes + role / tenant policy]
    P --> D[(Synthetic permission-filtered documents)]
    P --> A[(Synthetic access request state)]
    P --> L[(Audit event chain)]
    H[Separate human approver] -->|Independently authorized call| R
    O[Separate operator] -->|Independently authorized call| R
```

### What is actually implemented

| Control | Demonstration |
| --- | --- |
| **MCP server** | Authenticated JSON-RPC `tools/list` and `tools/call` over a deliberately bounded subset of the **2026-07-28 stateless Streamable HTTP** protocol, including required request metadata headers. |
| **OAuth resource-server authorization** | RS256 JWT verification with exact issuer, intended audience, expiry, not-before, signed scopes, and key-ID checks. RFC 9728-style protected resource metadata + bearer challenge. |
| **OAuth authorization-code + PKCE client** | Optional public-client utility creates S256 verifier/challenge, validates trusted authorization-server metadata, carries OAuth `state` and `resource` indicator, and exchanges the authorization code. Requires your own registered external identity provider. |
| **Tool permissions** | Central enforcement of scopes **and** human roles on every tool call; available tool list filtered by identity. Tool schema forbids extra arguments and self-asserted identity. |
| **Document authorization** | Synthetic tenant and group ACL checks happen **before** search results are returned to the model. One intentionally malicious document remains inert, labeled untrusted. |
| **Human-in-the-loop changes** | Employee request → distinct human approver → distinct operator. Access operations are simulated and never modify a real directory. Repeat execution is denied. |
| **Defense in depth** | Local agent tool allowlist, optional explicit human confirmation of pending requests, origin validation, JSON schema validation, and no bearer token logging in the application. |
| **Audit evidence** | Stored policy decisions and hash-linked events, with a verification utility. This is a demonstration of tamper detection, **not** a tamper-proof audit log. |
| **Security tests** | 54 automated tests as of December 28, 2026. JWT abuse, denied scopes, tenants, approval conflicts, injection data, protocol/header validation, PKCE helpers, and audit mutation detection. |

## Quick start (macOS, Linux, Windows via PowerShell equivalent)

Prerequisite: **Python 3.11 or newer**. You do not need a cloud account, paid API, or OAuth client registration for the local walkthrough.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python scripts/setup_demo.py
```

The setup command creates a **locally generated RSA private key** in `.local/issuer_private.pem`. The entire `.local/` directory is excluded from Git. No private signing key ships in this repository.

**Terminal 1: start the protected MCP service**

```bash
python -m agent_gateway.server
```

This demo runs on `127.0.0.1:8000` only. Health check: `http://127.0.0.1:8000/health`.

**Terminal 2: exercise authorization, ACLs, approval, and simulated execution**

```bash
source .venv/bin/activate
python scripts/demo_walkthrough.py
```

Expected highlights:

```text
Authenticated Alice tool list: search_documents, list_access_requests, request_privileged_access
South-tenant Mallory cannot see North Engineering docs: results=[]
Alice creates a pending request
Bob, a distinct approver, approves
Carol, a distinct operator, performs a synthetic execution
No real accounts, systems, or credentials were modified.
```

**Run the security suite**

```bash
python -m pytest -q
# 54 passed (verified in the authoring environment on December 28, 2026)
```

**Inspect protected resource metadata**

```bash
curl http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp
```

An unauthorized MCP request returns `401` with a `WWW-Authenticate: Bearer` challenge containing the protected-resource metadata URL.

## Synthetic personas and tool permissions

| Persona | Tenant | Server-verified rights | Intended role |
| --- | --- | --- | --- |
| Alice | north | `docs:read`, `access:request`, `access:list` | Employee / requester |
| Bob | north | `docs:read`, `access:approve`, `access:list` | Human approver |
| Carol | north | `docs:read`, `access:execute`, `access:list` | Distinct operator |
| Mallory | south | `docs:read`, `access:request`, `access:list` | Different-tenant employee |

A JWT signed for a different issuer or audience is rejected, even if its structure is otherwise valid. Knowing a tool name does not grant access to it. Model-supplied `subject`, `tenant`, or `groups` arguments cannot override claims verified by the server.

## Real AI model (optional)

By default, the gateway is completely offline and deterministic. A separate optional agent uses a chat-completions-compatible model API for deciding which allowed tools to call. **Only synthetic data should be sent to any external model.** API use can incur charges.

After starting the local MCP server:

```bash
export OPENAI_API_KEY='your-own-key'   # do not commit, print, or paste in public
python scripts/ask_agent.py 'Find the engineering onboarding document'
```

The model has **no** `approve_privileged_access` or `execute_approved_access` tools. By default it has only read-only tools. To allow it to *propose* a new pending synthetic access request, pass `--allow-request-proposals` and explicitly type `APPROVE` when prompted. A proposed request still needs separate Bob/Carol privileges before anything could be executed—even in simulation.

**Testing note:** This integration is implemented but was **not called against a paid model** in the authoring environment. The local server, client, and policy tests were run.

## External OAuth/OIDC authorization server (optional)

The local demo signer is **not a complete OAuth authorization server**. For a real authorization-code flow, register a public OAuth client with a trusted provider such as Microsoft Entra ID or Keycloak, with redirect URI `http://127.0.0.1:8765/callback`. The provider must support the scopes and resource audience you configure, and advertise `S256` support.

Set `GATEWAY_MODE=external`, `GATEWAY_ISSUER`, `GATEWAY_JWKS_URL`, `GATEWAY_AUDIENCE`, `GATEWAY_PUBLIC_BASE` (HTTPS), `GATEWAY_ALLOWED_ORIGINS`, and an appropriate database location. **No external environment is preconfigured or deployed.** An external deployment also requires proper TLS termination, ingress hardening, identity-provider claims mapping, operational audit logging, rate limiting, and security review. See [Limitations](docs/LIMITATIONS.md).

The optional client `scripts/login_pkce.py` supports a pre-registered public client and authorization-code exchange. See [OAuth Integration](docs/OAUTH_INTEGRATION.md) for the exact prerequisites and command structure.

## Explore the project

- [Architecture](docs/ARCHITECTURE.md): components, policy and trust boundaries.
- [Threat model](docs/THREAT_MODEL.md): attacker assumptions and mitigations.
- [Test matrix](docs/TEST_MATRIX.md): cases, commands, verified results, and open test gaps.
- [OAuth integration](docs/OAUTH_INTEGRATION.md): how to connect a real authorization server.
- [Known limitations](docs/LIMITATIONS.md): why this is not production-certified.
- [Interview walkthrough](docs/INTERVIEW_DEMO.md): 5-minute demo and questions to prepare for.
- [LinkedIn case study](docs/LINKEDIN_CASE_STUDY.md): accurate portfolio description and publication checklist.
- [Security policy](SECURITY.md): no secrets, no real systems, disclosure guidance.

## Repository structure

```text
src/agent_gateway/
  server.py          # MCP JSON-RPC HTTPS-ready resource server (local demo over HTTP)
  crypto.py          # JWT validation and local demo RSA key utilities
  pkce.py            # OAuth authorization-code / PKCE client helpers
  tools.py           # Tool schemas and central permissions
  storage.py         # Synthetic ACL filtering, access workflow, audit chain
  agent.py           # Optional constrained LLM tool caller
  client.py          # MCP wire client for the implemented subset
  demo_identity.py   # Four synthetic personas and short-lived test tokens
scripts/             # Demo setup, token minting, walkthrough, OAuth PKCE login
tests/               # Security and protocol regression tests
```

## Design principles

**Authorization must live outside the LLM.** A system prompt is not a security boundary. The model may propose an action, but the gateway independently validates identity, audience, scope, role, tenant, structured inputs, and approval state. A retrieved document is always treated as untrusted reference data.

**Portfolio attribution:** This lab was constructed with AI development assistance for review, testing, and extension. It is appropriate to describe it as an AI-assisted personal portfolio project. Do not represent it as an enterprise production deployment, and be prepared to independently explain and reproduce every security claim.

### Standards and references

- [MCP 2026-07-28 Streamable HTTP](https://modelcontextprotocol.org/specification/2026-07-28/basic/transports/streamable-http)
- [MCP 2026-07-28 authorization](https://modelcontextprotocol.org/specification/2026-07-28/basic/authorization)
- [MCP 2026-07-28 tools](https://modelcontextprotocol.org/specification/2026-07-28/server/tools)
- [RFC 9728: OAuth Protected Resource Metadata](https://www.rfc-editor.org/rfc/rfc9728)
- [RFC 8707: Resource Indicators](https://www.rfc-editor.org/rfc/rfc8707)
- [OWASP MCP Top 10: Insufficient Authentication and Authorization](https://owasp.github.io/www-project-mcp-top-10/2025/MCP07-2025%E2%80%93Insufficient-Authentication%26Authorization)

This is a security portfolio lab, not an audited security appliance or a warranty of compliance.

## Personal-data security and publication hardening (2026-12-28)

This repository **does not request your Google, LinkedIn, GitHub or employer passwords** and has no access to those accounts. Its default workflow uses synthetic people and documents, a local SQLite demo database, and an RSA key generated on your computer. The CLI binds only `127.0.0.1`, including when configured with external authorization settings. Never put the local `.local/` directory, environment variables, tokens, production customer records, or credentials into GitHub. The public repository should contain only source code and safe documentation.

Important limits: a public repository makes its **source code and Git history public**, not your private devices or accounts. It does not make a live service available unless **you separately run/deploy one**. No software can guarantee absolute security. External OAuth, remote deployment, real organizational directory access, and optional model APIs require separate opt-in configuration and independent security review. For local demos, run on a dedicated personal device, avoid employer-managed equipment and credentials, and shut the demo down when finished.

Hardening changes: stricter local key/database file permissions, mandatory TLS for non-loopback clients, capped streamed request bodies, no-store security response headers, and loopback-only CLI startup. Additional regression tests document these protections. GitHub: use a separate personal identity, passkeys or 2FA, minimal connector permissions, branch protection, Dependabot alerts, and secret scanning where available. Never publish a real signing key.
