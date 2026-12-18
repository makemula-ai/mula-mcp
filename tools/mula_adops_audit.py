#!/usr/bin/env python3
"""Read-only Mula AdOps Supply, Wrapper & Agent-Readiness CLI Auditor (MIT).

Pure Python stdlib implementation with strict SSRF guards. Audits any public
publisher domain's `/ads.txt`, homepage markup (GAM GPT, eager `<head>` GPT,
static ad unit paths, Prebid.js, CMP), and `/.well-known/ads-agent.json`.

Usage:
    python3 tools/mula_adops_audit.py mulatimes.com --json
    python3 tools/mula_adops_audit.py example.com --fail-on-high --timeout 10
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

SCHEMA_VERSION = "2026-12-18"
USER_AGENT = "Mula-AdOps-CLI/1.0 (+https://makemula.ai/open-web-index)"

BLOCKED_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
STATIC_GAM_PATH_RE = re.compile(r"""['"](/\d{5,12}/[A-Za-z0-9_.\-/]{2,80})['"]""")


class AuditValidationError(ValueError):
    """Raised when the target domain fails validation or SSRF protection."""


def normalize_domain(raw: str) -> str:
    text = str(raw or "").strip()
    if "://" in text:
        parsed = urllib.parse.urlparse(text)
        host = (parsed.hostname or "").strip().lower()
    else:
        host = text.split("/")[0].split(":")[0].strip().lower()
    host = host.rstrip(".")
    if not host or host in BLOCKED_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        raise AuditValidationError(f"Blocked or invalid host: {raw!r}")
    try:
        ipaddress.ip_address(host)
        raise AuditValidationError(f"Direct IP literal targets are blocked: {host!r}")
    except ValueError:
        pass
    if not DOMAIN_RE.fullmatch(host):
        raise AuditValidationError(f"Invalid public domain name: {raw!r}")
    return host


def validate_public_resolution(
    host: str,
    *,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
) -> List[str]:
    clean = normalize_domain(host)
    try:
        infos = resolver(clean, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AuditValidationError(f"DNS resolution failed for {clean}: {exc}") from exc

    ips: List[str] = []
    for info in infos:
        addr = info[4][0].split("%")[0]
        ip_obj = ipaddress.ip_address(addr)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise AuditValidationError(f"Target {clean} resolves to disallowed non-public IP {addr}")
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise AuditValidationError(f"No public IP addresses resolved for {clean}")
    return ips


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_public_url(
    url: str,
    *,
    timeout: float = 10.0,
    max_bytes: int = 512 * 1024,
    max_redirects: int = 4,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
) -> Dict[str, Any]:
    current = url
    opener = urllib.request.build_opener(_NoRedirectHandler())
    for _ in range(max_redirects + 1):
        parsed = urllib.parse.urlparse(current)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise AuditValidationError(f"Disallowed URL scheme or host: {current}")
        validate_public_resolution(parsed.hostname, resolver=resolver)
        req = urllib.request.Request(current, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(max_bytes)
                return {
                    "ok": 200 <= int(resp.status) < 400,
                    "status": int(resp.status),
                    "final_url": current,
                    "text": raw.decode("utf-8", errors="replace"),
                }
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location")
                if not loc:
                    return {"ok": False, "status": int(exc.code), "final_url": current, "text": ""}
                current = urllib.parse.urljoin(current, loc)
                continue
            return {
                "ok": False,
                "status": int(exc.code),
                "final_url": current,
                "text": exc.read(8192).decode("utf-8", errors="replace") if hasattr(exc, "read") else "",
            }
        except Exception as exc:
            return {"ok": False, "status": 0, "final_url": current, "text": "", "error": str(exc)[:180]}
    return {"ok": False, "status": 0, "final_url": current, "text": "", "error": "too_many_redirects"}


def analyze_ads_txt(text: str) -> Dict[str, Any]:
    total_lines = 0
    direct_count = 0
    reseller_count = 0
    syntax_errors = 0
    duplicate_lines = 0
    unique_ssps = set()
    seen_records = set()

    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" in line and "," not in line:
            continue
        total_lines += 1
        fields = [part.strip() for part in line.split(",")]
        if len(fields) < 3:
            syntax_errors += 1
            continue
        ssp_domain = fields[0].lower()
        seller_id = fields[1]
        rel = fields[2].upper()
        if rel not in ("DIRECT", "RESELLER") or not ssp_domain or not seller_id:
            syntax_errors += 1
            continue
        unique_ssps.add(ssp_domain)
        if rel == "DIRECT":
            direct_count += 1
        else:
            reseller_count += 1
        rec_key = (ssp_domain, seller_id, rel)
        if rec_key in seen_records:
            duplicate_lines += 1
        else:
            seen_records.add(rec_key)

    return {
        "total_lines": total_lines,
        "direct_count": direct_count,
        "reseller_count": reseller_count,
        "unique_ssps": sorted(unique_ssps),
        "duplicate_lines": duplicate_lines,
        "syntax_errors": syntax_errors,
    }


def analyze_homepage_html(html: str) -> Dict[str, Any]:
    body = html or ""
    lower = body.lower()
    head_end = lower.find("</head>")
    head_lower = lower[:head_end] if head_end != -1 else ""

    has_gam_gpt = ("securepubads.g.doubleclick.net/tag/js/gpt.js" in lower) or ("googletag.cmd.push" in lower)
    eager_head_gpt = (
        "securepubads.g.doubleclick.net/tag/js/gpt.js" in head_lower
        and "enablelazyload" not in lower
    )
    has_prebid = ("pbjs" in lower and ("pbjs.que" in lower or "prebid" in lower))
    has_cmp = any(sig in lower for sig in ("__tcfapi", "__gpp", "onetrust", "sourcepoint", "didomi", "quantcast"))
    static_paths = sorted({m.group(1) for m in STATIC_GAM_PATH_RE.finditer(body)})[:10]

    return {
        "has_gam_gpt": has_gam_gpt,
        "eager_head_gpt_no_lazy": eager_head_gpt,
        "has_prebid": has_prebid,
        "has_cmp": has_cmp,
        "static_gam_paths_observed": static_paths,
        "static_gam_path_count": len(static_paths),
    }


def audit_domain(
    domain_or_url: str,
    *,
    timeout: float = 10.0,
    fetcher: Optional[Callable[..., Dict[str, Any]]] = None,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
) -> Dict[str, Any]:
    """Run read-only /ads.txt, HTML stack, and ads-agent.json audit for a domain."""
    fetcher_fn = fetcher or fetch_public_url
    domain = normalize_domain(domain_or_url)
    validate_public_resolution(domain, resolver=resolver)

    home = fetcher_fn(f"https://{domain}/", timeout=timeout, resolver=resolver)
    ads_txt = fetcher_fn(f"https://{domain}/ads.txt", timeout=timeout, resolver=resolver)
    agent_json = fetcher_fn(f"https://{domain}/.well-known/ads-agent.json", timeout=timeout, resolver=resolver)

    findings: List[Dict[str, str]] = []

    ads_summary: Dict[str, Any]
    if ads_txt.get("ok") and ads_txt.get("text"):
        ads_summary = analyze_ads_txt(ads_txt["text"])
        if ads_summary["syntax_errors"] > 0:
            findings.append(
                {
                    "severity": "HIGH",
                    "code": "ADS_TXT_SYNTAX_ERRORS",
                    "message": f"/ads.txt contains {ads_summary['syntax_errors']} malformed record(s).",
                }
            )
        if ads_summary["duplicate_lines"] > 0:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "code": "ADS_TXT_DUPLICATES",
                    "message": f"/ads.txt contains {ads_summary['duplicate_lines']} duplicate seller line(s).",
                }
            )
        if ads_summary["total_lines"] == 0:
            findings.append(
                {
                    "severity": "HIGH",
                    "code": "ADS_TXT_EMPTY",
                    "message": "/ads.txt returned HTTP 200 but contains 0 valid seller records.",
                }
            )
    else:
        ads_summary = {"total_lines": 0, "direct_count": 0, "reseller_count": 0, "unique_ssps": [], "duplicate_lines": 0, "syntax_errors": 0}
        findings.append(
            {
                "severity": "HIGH",
                "code": "ADS_TXT_UNREACHABLE",
                "message": f"/ads.txt returned status {ads_txt.get('status', 0)}.",
            }
        )

    if home.get("ok") and home.get("text"):
        html_summary = analyze_homepage_html(home["text"])
        if html_summary["eager_head_gpt_no_lazy"]:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "code": "EAGER_HEAD_GPT_NO_LAZY_LOAD",
                    "message": "gpt.js loads in <head> without enableLazyLoad() observed.",
                }
            )
        if html_summary["static_gam_path_count"] > 0:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "code": "STATIC_GAM_PATHS_EXPOSED",
                    "message": f"Observed {html_summary['static_gam_path_count']} static GAM unit path(s) in HTML.",
                }
            )
        if not html_summary["has_cmp"]:
            findings.append(
                {
                    "severity": "INFO",
                    "code": "CMP_NOT_DETECTED_IN_STATIC_HTML",
                    "message": "No standard CMP marker detected in initial static HTML response.",
                }
            )
    else:
        html_summary = {"has_gam_gpt": False, "eager_head_gpt_no_lazy": False, "has_prebid": False, "has_cmp": False, "static_gam_paths_observed": [], "static_gam_path_count": 0}
        findings.append(
            {
                "severity": "HIGH",
                "code": "HOMEPAGE_UNREACHABLE",
                "message": f"Homepage https://{domain}/ returned status {home.get('status', 0)}.",
            }
        )

    agent_present = False
    if agent_json.get("ok") and agent_json.get("text"):
        try:
            json.loads(agent_json["text"])
            agent_present = True
        except Exception:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "code": "ADS_AGENT_JSON_INVALID",
                    "message": "/.well-known/ads-agent.json is reachable but invalid JSON.",
                }
            )
    if not agent_present:
        findings.append(
            {
                "severity": "INFO",
                "code": "ADS_AGENT_JSON_MISSING",
                "message": "No /.well-known/ads-agent.json manifest published yet.",
            }
        )

    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    med_count = sum(1 for f in findings if f["severity"] == "MEDIUM")
    return {
        "schema_version": SCHEMA_VERSION,
        "lineage": "[LIVE OBSERVED / TELEMETRY]",
        "domain": domain,
        "http": {
            "homepage_status": home.get("status", 0),
            "ads_txt_status": ads_txt.get("status", 0),
            "ads_agent_json_status": agent_json.get("status", 0),
        },
        "ads_txt": ads_summary,
        "html_stack": html_summary,
        "ads_agent_json_present": agent_present,
        "high_severity_count": high_count,
        "medium_severity_count": med_count,
        "findings": findings,
    }


def _format_human_report(report: Mapping[str, Any]) -> str:
    ads = report["ads_txt"]
    html = report["html_stack"]
    lines = [
        f"Mula AdOps Audit — {report['domain']} {report['lineage']}",
        f"HTTP: home={report['http']['homepage_status']} ads.txt={report['http']['ads_txt_status']} ads-agent.json={report['http']['ads_agent_json_status']}",
        f"ads.txt: total={ads['total_lines']} (DIRECT={ads['direct_count']}, RESELLER={ads['reseller_count']}, dupes={ads['duplicate_lines']}, syntax_errors={ads['syntax_errors']})",
        f"Stack: GAM_GPT={html['has_gam_gpt']} eager_head_no_lazy={html['eager_head_gpt_no_lazy']} Prebid={html['has_prebid']} CMP={html['has_cmp']} ads-agent.json={report['ads_agent_json_present']}",
        f"Summary: HIGH={report['high_severity_count']} MEDIUM={report['medium_severity_count']}",
    ]
    for finding in report["findings"]:
        lines.append(f"  [{finding['severity']}] {finding['code']}: {finding['message']}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit publisher ads.txt, GPT/Prebid markup, and ads-agent.json.")
    parser.add_argument("domain", help="Public publisher domain (e.g. mulatimes.com).")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 1 if any HIGH severity finding is reported.")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds (default: 10).")
    args = parser.parse_args(argv)

    try:
        report = audit_domain(args.domain, timeout=max(1.0, min(60.0, float(args.timeout))))
    except AuditValidationError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print(f"[error] {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(_format_human_report(report))

    if args.fail_on_high and int(report["high_severity_count"]) > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
