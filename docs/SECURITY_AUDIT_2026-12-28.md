# Security review: public-source portfolio release

Date: 2026-12-28

## Scope

Reviewed the 36-file original source package, then applied additional hardening and reran regression tests. This review concerns a synthetic, local Python development lab, **not** a production service, GitHub account audit, device audit, personal-data inventory, or independent penetration test.

## Changes made

- Local command always binds `127.0.0.1` even in external-IDP mode; no automatic public listener.
- The MCP client refuses plaintext non-loopback URLs before sending bearer tokens, and refuses embedded credentials, query strings, and noncanonical paths.
- Generated demo private keys and local SQLite state are created with owner-only file permissions. The local key directory is owner-only as well.
- Request bodies are read with a 16 KiB cap, including chunked requests; malformed Content-Length values produce client errors instead of an unhandled exception.
- Responses include no-store, no-cache, no-referrer, and nosniff headers.
- Added regression tests for privacy-sensitive defaults and a weekly dependency-update configuration.
- Eliminated a full personal name from the MIT license notice. No personal email, actual API token, GitHub access token, signing private key, customer data, or employer records is intentionally included.

## Verified

- 54 automated Python tests pass on the authoring environment. Tests include token validation, unauthorized tool access, tenant controls, approval workflows, prompt-injection content, local client URL validation, file permissions, default binding, and request size handling.
- Static credential-pattern scan on the release set found no private-key blocks, GitHub tokens, AWS access keys, or personal email addresses. This is a bounded heuristic scan, not proof of the absence of every possible secret.
- Archive membership includes only an explicit allowlist of source files and docs. Generated `.local/`, virtual environments, `.env`, database, logs, and Python caches are excluded.

## Residual risks and limitations

- No system is guaranteed 100% secure. Passing tests does not imply full coverage or a formal security certification.
- A public GitHub repository makes all published files and Git history public. Account protection depends on GitHub passkeys/2FA, session security, app access rights, and repository settings, none of which this code can verify.
- This demo's local RSA signer is **not** an OAuth authorization server. An external provider integration still requires validation, configuration, and consent.
- A public deployment is **not approved** by this review. There is no WAF, production-grade rate limiting, TLS ingress, independent penetration testing, hosted secret manager, or production incident response. Keep the gateway offline or on loopback.
- The optional LLM client makes a request to a model provider when explicitly invoked. It must only receive synthetic content. Do not run it with private, employment, account, or customer data.
- Automated third-party dependency vulnerability audits and live external-provider testing were not completed in this environment. Dependabot alerts and routine security updates should be enabled in the eventual personal repository.

## Safe publication rule

Publishing this repository's **sanitized source code** is lower risk than deploying the program. Do not create a hosted endpoint, connect real accounts, upload API keys, run the app on an employer-managed device, or grant GitHub/LinkedIn permissions beyond the minimum required.
