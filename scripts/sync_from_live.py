#!/usr/bin/env python3
"""Pull-only sync and validator for the public makemula-ai/mula-mcp repository.

Fetches ONLY already-public live production endpoints on https://mcp.makemula.ai:
  1. https://mcp.makemula.ai/static/mula_privacy_gatekeeper.js -> tools/mula_privacy_gatekeeper.js
  2. https://mcp.makemula.ai/.well-known/mcp.json              -> server.json (version & capability counts)

Never accesses any private repository, private credentials, or internal files.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
GATEKEEPER_URL = "https://mcp.makemula.ai/static/mula_privacy_gatekeeper.js"
MCP_MANIFEST_URL = "https://mcp.makemula.ai/.well-known/mcp.json"

GATEKEEPER_PATH = REPO_ROOT / "tools" / "mula_privacy_gatekeeper.js"
SERVER_JSON_PATH = REPO_ROOT / "server.json"

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_monorepo_ref", re.compile(r"makemula-ai-ops-monorepo", re.IGNORECASE)),
    ("banned_legacy_fastmcp", re.compile(r"(?:Mula|AdOps)\s+FastMCP", re.IGNORECASE)),
    ("banned_public_cls", re.compile(r"\b0\.000?\s*CLS\b", re.IGNORECASE)),
    ("banned_shadow_dom", re.compile(r"\bShadow DOM\b", re.IGNORECASE)),
    ("banned_smartscroll", re.compile(r"\bmula-smartscroll\b", re.IGNORECASE)),
    ("live_api_key", re.compile(r"\bmk_live_[A-Za-z0-9_-]{8,}\b")),
    ("oauth_token", re.compile(r"\bmula_at_[A-Za-z0-9_-]{8,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

SERVER_NAME_RE = re.compile(r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")


def _http_get_text(url: str) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "mula-mcp-public-sync/1.0 (+https://github.com/makemula-ai/mula-mcp)"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Unexpected HTTP {resp.status} from {url}")
        return resp.read().decode("utf-8")


def validate_repo() -> list[str]:
    errors: list[str] = []
    for fp in sorted(REPO_ROOT.rglob("*")):
        if not fp.is_file() or ".git" in fp.parts:
            continue
        if fp.resolve() == Path(__file__).resolve():
            continue
        rel = fp.relative_to(REPO_ROOT)
        text = fp.read_text(encoding="utf-8", errors="ignore")
        for label, pat in FORBIDDEN_PATTERNS:
            if pat.search(text):
                errors.append(f"Forbidden pattern ({label}) found in {rel}")
        if fp.suffix == ".json":
            try:
                json.loads(text)
            except Exception as exc:
                errors.append(f"Invalid JSON in {rel}: {exc}")

    try:
        srv = json.loads(SERVER_JSON_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        return errors + [f"Failed reading server.json: {exc}"]

    if srv.get("$schema") != "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json":
        errors.append("server.json $schema must be 2025-12-11")
    if not SERVER_NAME_RE.match(str(srv.get("name", ""))):
        errors.append(f"Invalid server.json name: {srv.get('name')!r}")
    desc = str(srv.get("description", ""))
    if not (1 <= len(desc) <= 100):
        errors.append(f"server.json description must be 1..100 chars (got {len(desc)})")
    if not SEMVER_RE.match(str(srv.get("version", ""))):
        errors.append(f"Invalid server.json version: {srv.get('version')!r}")
    repo = srv.get("repository") or {}
    if repo.get("url") != "https://github.com/makemula-ai/mula-mcp" or repo.get("source") != "github":
        errors.append("server.json repository must point to https://github.com/makemula-ai/mula-mcp (source=github)")
    remotes = srv.get("remotes") or []
    if not remotes or any(r.get("type") != "streamable-http" for r in remotes):
        errors.append("server.json remotes must use type='streamable-http'")

    gk_text = GATEKEEPER_PATH.read_text(encoding="utf-8") if GATEKEEPER_PATH.is_file() else ""
    if len(gk_text) < 1000 or "__MULA_PRIVACY_GATEKEEPER_ACTIVE__" not in gk_text:
        errors.append("tools/mula_privacy_gatekeeper.js looks truncated or invalid")

    return errors


def sync_from_live() -> bool:
    changed = False

    live_gk = _http_get_text(GATEKEEPER_URL)
    if len(live_gk) < 1000 or "__MULA_PRIVACY_GATEKEEPER_ACTIVE__" not in live_gk:
        raise RuntimeError("Fetched gatekeeper JS failed sanity check; refusing to overwrite")
    if not GATEKEEPER_PATH.is_file() or GATEKEEPER_PATH.read_text(encoding="utf-8") != live_gk:
        GATEKEEPER_PATH.write_text(live_gk, encoding="utf-8")
        changed = True
        print("[SYNC] Updated tools/mula_privacy_gatekeeper.js from live production endpoint")

    live_manifest = json.loads(_http_get_text(MCP_MANIFEST_URL))
    srv = json.loads(SERVER_JSON_PATH.read_text(encoding="utf-8"))
    live_version = str(live_manifest.get("version") or "").strip()
    if live_version and SEMVER_RE.match(live_version) and srv.get("version") != live_version:
        srv["version"] = live_version
        changed = True
        print(f"[SYNC] Updated server.json version -> {live_version}")

    live_caps = live_manifest.get("capabilities") or {}
    pub_meta = srv.setdefault("_meta", {}).setdefault("io.modelcontextprotocol.registry/publisher-provided", {})
    srv_caps = pub_meta.setdefault("capabilities", {})
    for key in ("tools", "prompts", "resources", "skills"):
        val = live_caps.get(key)
        if isinstance(val, int) and val > 0 and srv_caps.get(key) != val:
            srv_caps[key] = val
            changed = True
            print(f"[SYNC] Updated server.json capabilities.{key} -> {val}")

    if changed:
        SERVER_JSON_PATH.write_text(json.dumps(srv, indent=2) + "\n", encoding="utf-8")

    return changed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Validate and pull-sync public makemula-ai/mula-mcp assets.")
    parser.add_argument("--sync", action="store_true", help="Pull updates from live public https://mcp.makemula.ai endpoints.")
    parser.add_argument("--validate", action="store_true", help="Run schema, JSON, and zero-leak checks.")
    args = parser.parse_args(argv)

    if args.sync:
        changed = sync_from_live()
        if not changed:
            print("[OK] Already in sync with live https://mcp.makemula.ai endpoints.")

    errors = validate_repo()
    if errors:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print("[OK] Public repo validation passed (2025-12-11 schema, JSON syntax, 0 forbidden leaks).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
