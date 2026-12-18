from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT_DIR / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import mula_adops_audit as auditor  # noqa: E402


def _public_resolver(*args, **kwargs):
    return [(2, 1, 6, "", ("93.184.216.34", 443))]


class TestMulaAdOpsAudit(unittest.TestCase):
    def test_ssrf_blocks_private_loopback_and_metadata_hosts(self) -> None:
        for bad in ("localhost", "127.0.0.1", "http://169.254.169.254/latest", "metadata.google.internal", "corp.internal"):
            with self.assertRaises(auditor.AuditValidationError):
                auditor.normalize_domain(bad)

        private_resolver = lambda *a, **kw: [(2, 1, 6, "", ("10.0.0.5", 443))]
        with self.assertRaises(auditor.AuditValidationError):
            auditor.validate_public_resolution("example.com", resolver=private_resolver)

    def test_ads_txt_and_html_analysis_flags_high_and_medium_findings(self) -> None:
        def fake_fetch(url: str, **kwargs):
            if url.endswith("/ads.txt"):
                return {
                    "ok": True,
                    "status": 200,
                    "final_url": url,
                    "text": (
                        "google.com, pub-123, DIRECT, f08c47fec0942fa0\n"
                        "google.com, pub-123, DIRECT, f08c47fec0942fa0\n"
                        "bad_line_without_commas\n"
                    ),
                }
            if url.endswith("/.well-known/ads-agent.json"):
                return {"ok": False, "status": 404, "final_url": url, "text": ""}
            return {
                "ok": True,
                "status": 200,
                "final_url": url,
                "text": (
                    "<html><head>"
                    "<script async src='https://securepubads.g.doubleclick.net/tag/js/gpt.js'></script>"
                    "</head><body>"
                    "<script>googletag.defineSlot('/1234567/homepage_top', [300, 250], 'div-gpt-1'); window.pbjs={que:[]};</script>"
                    "</body></html>"
                ),
            }

        report = auditor.audit_domain("publisher.example", fetcher=fake_fetch, resolver=_public_resolver)
        codes = {f["code"] for f in report["findings"]}
        self.assertEqual(report["ads_txt"]["duplicate_lines"], 1)
        self.assertEqual(report["ads_txt"]["syntax_errors"], 1)
        self.assertIn("ADS_TXT_SYNTAX_ERRORS", codes)
        self.assertIn("ADS_TXT_DUPLICATES", codes)
        self.assertIn("EAGER_HEAD_GPT_NO_LAZY_LOAD", codes)
        self.assertIn("STATIC_GAM_PATHS_EXPOSED", codes)
        self.assertEqual(report["high_severity_count"], 1)

    def test_cli_json_and_fail_on_high_exit_codes(self) -> None:
        clean_fetch = lambda url, **kwargs: (
            {"ok": True, "status": 200, "final_url": url, "text": "google.com, pub-1, DIRECT, f08c47fec0942fa0\n"}
            if url.endswith("/ads.txt")
            else (
                {"ok": True, "status": 200, "final_url": url, "text": '{"schema":"adcp"}'}
                if url.endswith("/.well-known/ads-agent.json")
                else {"ok": True, "status": 200, "final_url": url, "text": "<html><body><script>__tcfapi('addEventListener',2,()=>{});</script></body></html>"}
            )
        )
        with mock.patch.object(auditor, "fetch_public_url", side_effect=clean_fetch):
            with mock.patch.object(auditor, "validate_public_resolution", return_value=["93.184.216.34"]):
                self.assertEqual(auditor.main(["clean-pub.example", "--json", "--fail-on-high"]), 0)

        broken_fetch = lambda url, **kwargs: {"ok": False, "status": 404, "final_url": url, "text": ""}
        with mock.patch.object(auditor, "fetch_public_url", side_effect=broken_fetch):
            with mock.patch.object(auditor, "validate_public_resolution", return_value=["93.184.216.34"]):
                self.assertEqual(auditor.main(["broken-pub.example", "--fail-on-high"]), 1)


if __name__ == "__main__":
    unittest.main()
