# Five-minute technical interview demonstration

Be ready to run this with a laptop, explain the security boundaries, and answer follow-up questions without relying on AI-written talking points.

**0:00 — Context**: "I built an AI-assisted personal security lab demonstrating how model-controlled MCP tools are governed by identity and authorization controls outside the model. It uses synthetic data and simulated privileged requests."

**0:45 — Architecture**: Point to the Mermaid diagram. Distinguish the OAuth issuer, the client, the MCP resource server, the tool policy, and the synthetic data store. Explain why the server validates `iss`, `aud`, signature, and `scp` for every bearer request.

**1:30 — Live tool list**: Start `python -m agent_gateway.server` and `python scripts/demo_walkthrough.py`. Show Alice's limited tool list. Emphasize that Bob's approval tool is *not* in Alice's token-backed tool set.

**2:15 — Isolation test**: Demonstrate Mallory's failed cross-tenant search, then explain server-side ACL filtering. The fake malicious document can tell the model to execute `approve_privileged_access`, but those bytes are never interpreted as executable instructions by the gateway.

**3:00 — Human approval**: Show Alice's pending request, Bob's independent approval and Carol's simulated execution. Explain separation of duties and why the model cannot approve or execute this action.

**4:00 — Proof**: Run `pytest -q`. Show attack cases, including wrong audience, forged signature, expired token, origin and header mismatches, JSON schema violations and audit mutation detection.

**4:45 — Honest boundaries**: "This is a local lab. It's not a full MCP implementation or an enterprise deployment. To put it into production I'd use a tested SDK, real Entra/OIDC integration, external policy engine, hardened storage and independent red-team validation."

### Questions you should be able to answer

- Why isn't a system prompt an authorization boundary?
- What's the difference between authentication, OAuth authorization scopes, RBAC, and ABAC?
- Why validate the intended audience of a JWT? How does that prevent token confusion?
- How does a tool listing differ from permission to invoke a tool?
- What is PKCE S256, and what are `state` and OAuth resource indicators protecting?
- How do you protect against an instruction embedded in a retrieved document?
- What are the security limits of human-in-the-loop approvals when the approver is tricked?
- Why doesn't a hash-chained SQLite log constitute immutable audit evidence?
- What would you change before connecting to a real Entra environment?
- What parts were created with AI assistance, and what did you personally verify and learn?
