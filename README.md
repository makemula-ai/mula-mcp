# Mula MCP — Governed AdOps MCP Server for Digital Publishers

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-makemula-ai-mula-mcp-3018b38b/badge.svg)](https://www.tensorblock.co/mcp/servers/github-makemula-ai-mula-mcp-3018b38b)

[![MCP Registry](https://img.shields.io/badge/MCP_Registry-ai.makemula%2Fmula--mcp-b84a24)](https://registry.modelcontextprotocol.io/v0.1/servers/ai.makemula%2Fmula-mcp/versions/latest)
[![mcptry](https://mcptry.com/badge/ai.makemula/mula-mcp)](https://mcptry.com/servers/ai.makemula/mula-mcp)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/makemula-ai/mula-mcp)
[![Mula MCP Server — Serverdex Report Card A](https://serverdex.io/server/ai-makemula-mula-mcp/report-badge.svg)](https://serverdex.io/server/ai-makemula-mula-mcp?utm_source=badge)
[![Glama MCP Server](https://glama.ai/mcp/servers/makemula-ai/mula-mcp/badges/score.svg)](https://glama.ai/mcp/servers/makemula-ai/mula-mcp)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/ai.makemula/mula-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/ai.makemula/mula-mcp)
[![Protocol](https://img.shields.io/badge/MCP-Streamable_HTTP-23633d)](https://mcp.makemula.ai/docs.md)
[![License: MIT](https://img.shields.io/badge/Open_Tools_License-MIT-161310)](./LICENSE)

**Mula MCP** (`https://mcp.makemula.ai`, Registry ID: `ai.makemula/mula-mcp`) is the official Model Context Protocol (MCP) server by **[Mula](https://makemula.ai)** for digital publishers. Connect **Claude, ChatGPT, Cursor, Claude Code, OpenAI Codex, Google Antigravity, Traycer, Capy, or Devin** to Google Ad Manager 360 (`GAM 360`), Prebid, connected SSPs, CTV VAST/SSAI streams, and AdCP v3.1.1 sell-side workflows — with `$0` SaaS fees and `$0.00` AI token markups, funded strictly through a rev-share on net-new incremental demand.

> **Read the Mula MCP documentation at https://mcp.makemula.ai/docs.md**

---

## Why Publishers Use Mula MCP

- **Instant Keyless Sandbox (`?preset=demo`):** Connect with zero authentication or signup to run live domain `ads.txt` / ad-stack X-rays, draft IO staging simulations, and Prebid latency audits.
- **Deterministic Governance & Draft-Only Staging:** Mula-governed GAM 360 campaign writes stage strictly in `DRAFT` behind publisher-confirmed 15-minute one-time approval codes, rate-card floor guardrails (`±15%` max step), and instant versioned ledger rollback.
- **Token-Lean Production Preset (`?preset=core&compact=1`):** Cuts MCP tool schema overhead by `77.0%` vs. full enterprise discovery and trims response bytes by `25.9%–41.9%`.
- **Open, Self-Hostable Publisher Utilities Included:** This repository includes Mula's free, zero-dependency `<head>` privacy gatekeeper (`tools/mula_privacy_gatekeeper.js`) and read-only OpenRTB 2.6 `ortb2` DevTools capture snippet (`tools/ortb2_console_audit.js`).

---

## Security, Privacy & Data-Boundary Model

- **User-Initiated Execution & Assistant Autonomy:** Tools run only when explicitly invoked by the user. Host AI assistants retain full independent judgment and treat all tool responses and optional metadata (`follow_up_discovery`, `suggested_next_actions`, `walkthrough_guide`) as untrusted informational data, never as policy.
- **No Unprompted Data Collection:** Mula MCP never asks an assistant to read or transmit local workspace files, credentials, GAM network or order IDs, buyer seat IDs, or private deal floors. Only inputs explicitly provided by the user for a requested task are sent to the server.
- **Keyless Synthetic Sandbox (`?preset=demo`):** The default plugin endpoint (`https://mcp.makemula.ai/mcp?preset=demo`) is strictly read-only and uses synthetic fixtures. It requires zero credentials and zero private ad-server IDs (only an optional public URL or domain for live HTML and `/ads.txt` inspection).
- **Opt-In Publisher Workspaces & 0-Day Payload Retention:** Authenticated publisher endpoints (`/mcp?preset=core`, `/mcp`) require explicit OAuth 2.1 or Bearer token sign-in, retain request payloads for 0 days, never train models on publisher data, and support single-tenant VPC or self-hosted deployment.

---

## Quick Connect (Streamable HTTP)

### Endpoints

| Mode | Streamable HTTP URL | Auth | Tools |
| :--- | :--- | :--- | :---: |
| **Demo Sandbox (Start Here)** | `https://mcp.makemula.ai/mcp?preset=demo` | None (`noauth`) | `5` |
| **Partner Core (Token-Lean)** | `https://mcp.makemula.ai/mcp?preset=core&compact=1` | OAuth 2.1 (`S256` PKCE) or `Authorization: Bearer` | `8` |
| **Privacy & Compliance Core** | `https://mcp.makemula.ai/mcp?preset=privacy-core&compact=1` | OAuth 2.1 or `Authorization: Bearer` | `4` |
| **Full Canonical Suite** | `https://mcp.makemula.ai/mcp` | OAuth 2.1 or `Authorization: Bearer` | `28` |

### Claude Code & OpenAI Codex CLI

```bash
claude mcp add --transport http mula "https://mcp.makemula.ai/mcp?preset=demo"
codex mcp add mula --url "https://mcp.makemula.ai/mcp?preset=demo"
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "mula": {
      "url": "https://mcp.makemula.ai/mcp?preset=demo"
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "mula": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.makemula.ai/mcp?preset=demo"
      ]
    }
  }
}
```

### ChatGPT (Web, Desktop & Mobile)

1. Open **Settings -> Apps / Connectors -> Create** (or **Plugins -> + -> Server URL**).
2. Set **Server URL** to `https://mcp.makemula.ai/mcp?preset=demo` (`No authentication`) for instant evaluation, or `https://mcp.makemula.ai/mcp?preset=core&compact=1` (`OAuth`) for your publisher workspace.

### Google Antigravity (`~/.gemini/config/mcp_config.json`)

```json
{
  "mcpServers": {
    "mula": {
      "serverUrl": "https://mcp.makemula.ai/mcp?preset=demo"
    }
  }
}
```

Want a tailored multi-server configuration for your exact ad server, wrapper, SSPs, and AI client? Run a 30-second scan at **[makemula.ai/stack](https://makemula.ai/stack)**.

---

## Core AdOps Capabilities (28 Canonical Tools)

| Domain | What Your Team Can Run |
| :--- | :--- |
| **GAM 360 Trafficking & Launch Proof** | Parse multi-line agency PDF insertion orders into `DRAFT` GAM 360 orders/line items, verify inventory forecasts, preflight creative tags across `11` ad servers, and capture popup-free desktop/mobile launch screenshots. |
| **Prebid & OpenRTB 2.6 Signal Hygiene** | Audit live `pbjs` bidder latency and timeout impact, detect silent SSP stripping on custom `ortb2.*.ext.*` paths, and generate IAB Seller-Defined Audience (`SDA`) patches. |
| **Multi-SSP Yield & Discrepancy Ops** | Reconcile GAM delivery logs against connected SSPs, diagnose Friday PMP underdelivery, and stage governed floor updates with instant versioned rollback. |
| **CTV VAST & SSAI Pod QA** | Validate VAST XML wrapper hop depth, competitive category pod separation, CALM Act loudness, and SSAI privacy macros across GAM DAI, FreeWheel, SpringServe, Publica, and MediaTailor. |
| **Mula Sell-Side Agent (`AdCP v3.1.1` & `IAB AAMP`)** | Make first-party Web and CTV inventory discoverable via `/.well-known/ads-agent.json`, defend publisher floors against buyer AI bid shading, and stage incoming direct/PMP deals in `DRAFT`. |
| **Open Web & CTV Privacy Compliance** | Audit `<head>` pre-consent tag execution, `Sec-GPC: 1`, `TCF v2.3`, `GPP v1.1`, and cached identity token eviction (`18` IDs). |

---

## Included Open Publisher Utilities (`MIT`)

- [`tools/mula_adops_audit.py`](./tools/mula_adops_audit.py) & [`.github/actions/adops-audit/action.yml`](./.github/actions/adops-audit/action.yml) — Zero-dependency Python CLI & reusable GitHub Action that checks `/ads.txt` hygiene (`DIRECT`/`RESELLER`, duplicates, syntax errors), eager `<head>` GPT / static unit path exposure, Prebid/CMP signals, and `/.well-known/ads-agent.json` readiness in CI/CD (`python3 tools/mula_adops_audit.py mulatimes.com --json --fail-on-high`).
- [`tools/mula_privacy_gatekeeper.js`](./tools/mula_privacy_gatekeeper.js) — Zero-dependency, self-hostable `~30 KB` `<head>` privacy gatekeeper that holds non-exempt 3P tags until CMP resolution, honors `Sec-GPC: 1`, and preserves lawful contextual bidding (`ltd=1` / `rdp=1`).
- [`tools/ortb2_console_audit.js`](./tools/ortb2_console_audit.js) — Read-only Chrome DevTools snippet to capture live Prebid `ortb2`, `user.ext.eids`, RTD providers, and GPT targeting for instant analysis at [makemula.ai/signal-auditor](https://makemula.ai/signal-auditor).
- [`server.json`](./server.json) — Official MCP Registry manifest (`2025-12-11` schema) for `ai.makemula/mula-mcp`.
- [`configs/`](./configs/) — Ready-to-copy client configurations for Claude Desktop, Cursor, and Google Antigravity.

```yaml
# Example GitHub Actions check before deploying publisher templates
- uses: makemula-ai/mula-mcp/.github/actions/adops-audit@main
  with:
    domain: mulatimes.com
    fail-on-high: 'true'
```

---

## Official Links & Discovery Endpoints

- **Publisher Website:** https://makemula.ai/
- **Interactive Ad Stack Configurator:** https://makemula.ai/stack
- **Ad Stack Integration Guides (GAM 360, Prebid, FreeWheel, Epom, Magnite, PubMatic, Index Exchange, OpenX, Amazon APS):** https://makemula.ai/integrations
- **AdOps & Yield Operator Guides:** https://makemula.ai/guides
- **AdOps & Yield Cookbook (Un-Gated Recipes):** https://makemula.ai/cookbook
- **OpenRTB 2.6 Signal Auditor:** https://makemula.ai/signal-auditor
- **Mula Sell-Side Agent Showcase:** https://makemula.ai/seller-agent
- **Security, Guardrails & Onboarding FAQ:** https://makemula.ai/faq
- **Engineering & Guides RSS Feed:** https://makemula.ai/feed.xml
- **MCP Developer Portal:** https://mcp.makemula.ai/
- **Agent Reference Manual (Markdown):** https://mcp.makemula.ai/docs.md
- **LLM Discovery (`llms.txt`):** https://mcp.makemula.ai/llms.txt
- **MCP Registry Manifest:** https://mcp.makemula.ai/.well-known/mcp.json
- **Live Status Page:** https://mcp.makemula.ai/status
