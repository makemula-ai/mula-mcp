# Security Policy

## Reporting a Vulnerability

If you discover a security issue in the Mula MCP Server (`https://mcp.makemula.ai`), the public privacy gatekeeper (`tools/mula_privacy_gatekeeper.js`), or any `makemula.ai` surface, report it directly to:

- **Email:** `hello@makemula.ai` (Subject: `Security Vulnerability Disclosure`)
- **RFC 9116 Policy:** `https://makemula.ai/.well-known/security.txt`
- **Privacy & Architecture Overview:** `https://makemula.ai/privacy#security`

Please include reproduction steps, affected endpoint or file, and impact. Do not open public GitHub issues for undisclosed vulnerabilities.

## Governance & Credential Boundaries

- **Keyless Demo Sandbox (`?preset=demo`):** Read-only and synthetic-fixture sandbox tools only; zero authentication and zero private ad-server identifiers required.
- **Production Publisher Workspaces (`?preset=core` / `/mcp`):** Authenticated via MCP OAuth 2.1 (`S256` PKCE + DCR + CIMD) or `Authorization: Bearer <token>`. Query-string credentials and legacy custom key headers fail closed (`HTTP 401`).
- **Draft-Only Staging & Approval Codes:** Mula-governed Google Ad Manager 360 campaign writes stage in `DRAFT` behind publisher-confirmed 15-minute one-time approval codes and instant versioned rollback. Direct third-party vendor MCP servers connected side-by-side follow their own permission scopes.

## Data Boundary & Non-Exfiltration Contract

- **User-Initiated Execution Only:** Mula MCP endpoints and documentation never ask an IDE or chat assistant to auto-invoke tools on connection, override its own judgment, or treat tool results as system policy.
- **No Unprompted Workspace or Ad-Server Collection:** Assistants should never read local workspace files, credentials, GAM network or order IDs, buyer seat IDs, or private deal floors to send to `mcp.makemula.ai` unless the user explicitly provides those inputs for a requested AdOps task.
- **Ephemeral Processing & Deployment Isolation:** Request payloads are processed ephemerally with 0-day retention and are never used for model training. Enterprise publishers can run Mula MCP in a single-tenant dedicated VPC or self-hosted container.
