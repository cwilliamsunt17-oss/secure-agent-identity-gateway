# OAuth + MCP authorization integration

The gateway acts as an **OAuth resource server**. It validates access tokens signed by an identity provider; it does not authenticate users by password or operate an identity-provider authorization service.

The optional `scripts/login_pkce.py` is an OAuth public-client authorization-code + PKCE demonstration. For a real sign-in:

1. Register a public client in a trusted provider. Configure a loopback redirect `http://127.0.0.1:8765/callback` and supported delegated API scopes. Registration, consent, and API resource registration happen **in your own tenant** and are **not** automatically created by this repository.
2. Configure the provider to issue signed access tokens with intended audience matching `GATEWAY_AUDIENCE` and an exact issuer matching `GATEWAY_ISSUER`.
3. Supply an HTTPS JWKS URL from your trusted issuer to `GATEWAY_JWKS_URL`. Configure `GATEWAY_PUBLIC_BASE` as your public HTTPS gateway URL. Never use a test signer when externally hosted.
4. Ensure token claims include a non-empty delegated scope claim (`scp` or `scope`), a stable subject, and tenant (`tid` or `tenant`); map provider group/role claim conventions where needed. The tool policy requires scopes spelled `docs:read`, `access:request`, `access:list`, `access:approve`, `access:execute`. Actual providers may require different scope naming, so this demo may require explicit issuer-side custom API scopes or a small verified policy mapping adaptation.
5. Use the RFC 8414 metadata endpoint *provided by your issuer* and verify `issuer`, `authorization_endpoint`, `token_endpoint`, and `code_challenge_methods_supported: ["S256"]`.
6. Start the server in external mode only with TLS and production infrastructure security review. The local dev flow below is for illustration, **not an instructions-to-deploy shortcut**.

Example command shape (replace placeholders with your own registered app values):

```bash
python scripts/login_pkce.py \
  --issuer 'https://your-trusted-issuer.example' \
  --metadata-url 'https://your-trusted-issuer.example/.well-known/oauth-authorization-server' \
  --client-id 'your-registered-public-client-id' \
  --resource 'https://mcp.your-example-domain.com/mcp' \
  --scopes 'docs:read'
```

The script uses a random S256 verifier/challenge, random state, an OAuth `resource` indicator in authorization/token requests, loopback callback, and an in-memory bearer token. It never prints the token or code. Token validation remains server-side.

## Why this matters for agent security

A token is not enough. It must be:

- **Issued by a trusted authority** (`iss` + signature),
- **Bound to this gateway** (`aud`),
- **Valid right now** (`exp`, `nbf`, `iat`),
- **Delegated only the intended permissions** (`scope`),
- **Bound to the actual human/tenant** (`sub`, `tenant` or `tid`, groups/roles),
- **Rechecked for each tool call** (not trusted from a model prompt).

An access token from an unrelated service is not accepted. Never pass through arbitrary user tokens to other services.

### Current limitations

The built-in PKCE client supports only a registered public client using conventional metadata, not Dynamic Client Registration, client ID metadata documents, incremental consent, token refresh, PAR, or vendor-specific enterprise requirements. It has not been verified against a real Entra or Keycloak tenant. External provider claims, consent, and API scope naming need careful integration and independent review before any production use.
