# Architecture and trust boundaries

## Components

1. **Agent client**: optional LLM-powered `Agent`, local MCP client. Only read tools are presented to the LLM by default. Potential access-request creation requires terminal confirmation.
2. **MCP resource server**: `POST /mcp`, protocol revision `2026-07-28` (tools subset), returns JSON-RPC. Metadata endpoint for protected resource discovery. Authenticated `GET /mcp` is deliberately not supported by this protocol revision.
3. **JWT trust gate**: verifies RS256, trusted JWKS/public key, `iss`, `aud`, `exp`, `iat`, `nbf`, `sub`, delegated scope and tenant claims. External mode pins JWKS URL over HTTPS. Demo mode verifies an opt-in, locally generated RSA public key.
4. **Reference monitor**: role + scope per tool; rejects caller-supplied identity substitutions or unexpected arguments. The model cannot authorize itself.
5. **Synthetic data layer**: SQLite request states/audit; fixed fake document list; group and tenant filters applied before response construction.
6. **Human operations**: Bob/Carol represent independently authenticated approver and operator. They are simulated actors only; there is no email, ticketing, directory, or privileged account write integration.

## End-to-end allowed path

```mermaid
sequenceDiagram
    participant H as Alice / human user
    participant C as Agent or MCP client
    participant M as MCP gateway
    participant P as Policy / synthetic store
    participant A as Bob / approver
    participant O as Carol / operator
    H->>C: Request read of permitted synthetic document
    C->>M: tools/call + Bearer access token
    M->>M: Validate signature, issuer, audience and time
    M->>P: Enforce scope, tenant, group ACL
    P-->>M: Permitted synthetic text marked untrusted
    M-->>C: JSON-RPC tool result
    H->>C: Request synthetic elevated access
    C->>M: request_privileged_access
    M->>P: Persist status=pending
    M-->>C: Pending request ID; no privilege granted
    A->>M: Independently authorized approve_privileged_access
    M->>P: Verify different human, same tenant, pending
    O->>M: Independently authorized execute_approved_access
    M->>P: Verify different operator; record simulated execution
```

## Secure defaults

- Demo server only binds loopback. Demo private key generated into gitignored `.local/` with file mode `0600`.
- Deny by default for missing, invalid, expired, or wrong-audience tokens.
- `Origin` checked against explicit allowlist; `Host` restricted for demo.
- Small bounded MCP JSON payload; unexpected attributes rejected.
- Token identities come only from signature-verified claims, not model arguments.
- Access grants are not real, and are never executed by LLM tools.
- No raw access tokens in application audit records.

## Threat boundary to external LLMs

The model-facing tools are a strict subset. Even an instruction-injected document cannot add an approval tool to the allowlist or add roles/scopes to its bearer token. However, a model may still produce misleading prose or be socially engineered into proposing a pending request; a person must inspect and approve such proposals. Retrieved reference text is explicitly labeled untrusted, but labeling is not itself a security control.
