# Security Policy

## Reporting a Vulnerability

If you discover a security issue in the Mula MCP Server (`https://mcp.makemula.ai`), the public privacy gatekeeper (`tools/mula_privacy_gatekeeper.js`), or any `makemula.ai` surface, report it directly to:

- **Email:** `hello@makemula.ai` (Subject: `Security Vulnerability Disclosure`)
- **RFC 9116 Policy:** `https://makemula.ai/.well-known/security.txt`
- **Privacy & Architecture Overview:** `https://makemula.ai/privacy#security`

Please include reproduction steps, affected endpoint or file, and impact. Do not open public GitHub issues for undisclosed vulnerabilities.

## Governance & Credential Boundaries

- **Keyless Demo Sandbox (`?preset=demo`):** Read-only and draft-sandbox tools only; zero authentication required.
- **Production Publisher Workspaces (`?preset=core` / `/mcp`):** Authenticated via MCP OAuth 2.1 (`S256` PKCE + DCR + CIMD) or `Authorization: Bearer <token>`. Query-string credentials and legacy custom key headers fail closed (`HTTP 401`).
- **Draft-Only Staging & Approval Codes:** Mula-governed Google Ad Manager 360 campaign writes stage in `DRAFT` behind publisher-confirmed 15-minute one-time approval codes and instant versioned rollback. Direct third-party vendor MCP servers connected side-by-side follow their own permission scopes.
