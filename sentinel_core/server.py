"""Zero-dependency HTTP Control Plane API + Command Center UI server."""

from __future__ import annotations

import base64
import hmac
import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse, parse_qs

from .audit import AuditLedger
from .enterprise_audit_compliance import COMPLIANCE_FRAMEWORK_CATALOG, generate_compliance_crosswalk
from .enterprise_ui_commercial import (
    TIER_FEATURES,
    VULNERABILITY_SLA_HOURS,
    aggregate_subsystem_banner,
    build_ciso_kpi_summary,
    collect_redacted_support_bundle,
    security_headers_for_ui,
)
from .eval_harness import run_evaluation_suite
from .governance import ApprovalQueue, generate_evidence_bundle
from .graph import build_quantai_reference_graph
from .metrics import format_prometheus_metrics
from .pinning import ManifestPinStore
from .scanner import scan_local_clients

REPO_ROOT = Path(__file__).resolve().parent.parent
ASSETS = Path(__file__).resolve().parent
if (ASSETS / "suites").is_dir():
    WEB_INDEX = ASSETS / "web" / "index.html"
    DEFAULT_SUITE = ASSETS / "suites" / "mcp_attacks_v2.json"
    OPENAPI_SPEC = ASSETS / "spec" / "openapi.json"
else:
    WEB_INDEX = REPO_ROOT / "web" / "index.html"
    DEFAULT_SUITE = REPO_ROOT / "eval" / "suites" / "mcp_attacks_v2.json"
    OPENAPI_SPEC = REPO_ROOT / "docs" / "openapi.json"


def read_ui_token(path: Path) -> bytes:
    with path.open("rb") as stream:
        token = stream.read(260)
    if not re.fullmatch(rb"[A-Za-z0-9_-]{32,256}(?:\r?\n)?", token):
        raise ValueError("Invalid token file")
    return token.rstrip(b"\r\n")


def authorized(headers, token: bytes) -> bool:
    values = headers.get_all("Authorization", [])
    if len(values) != 1:
        return False
    scheme, _, value = values[0].partition(" ")
    if scheme.lower() == "basic":
        expected = base64.b64encode(b"sentinel:" + token)
    elif scheme.lower() == "bearer":
        expected = token
    else:
        return False
    return hmac.compare_digest(value.encode("utf8"), expected)


class SentinelAPIHandler(BaseHTTPRequestHandler):
    def _apply_security_headers(self) -> None:
        for k, v in security_headers_for_ui().items():
            self.send_header(k, v)

    def _send_json(self, payload: Dict[str, Any] | list, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._apply_security_headers()
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            # The tab may have navigated away while a report was being built.
            self.close_connection = True

    def _authorized(self) -> bool:
        token_file = getattr(self.server, "token_file", None)
        if token_file is not None:
            try:
                token = read_ui_token(token_file)
            except (OSError, ValueError):
                self._send_json({"error": "Authentication unavailable"}, status=503)
                return False
            if not authorized(self.headers, token):
                self.send_response(HTTPStatus.UNAUTHORIZED)
                self.send_header("WWW-Authenticate", 'Basic realm="MCP Sentinel"')
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self._apply_security_headers()
                self.end_headers()
                return False
        return True

    def do_POST(self) -> None:  # noqa: N802
        self._body_started = False
        try:
            from .policy_fixtures import MAX_BYTES, parse_cases
            from .policy_checks import check_policy

            self.close_connection = True
            path = urlparse(self.path).path
            if path != "/api/policy/check":
                self._send_json({"error": "Not found"}, status=404)
                return
            engine = getattr(self.server, "policy_engine", None)
            if engine is None or not getattr(self.server, "token_file", None):
                self._send_json({"error": "Policy checks disabled"}, status=404)
                return
            if not self._authorized():
                return
            port = self.server.server_port
            hosts = self.headers.get_all("Host", [])
            origins = self.headers.get_all("Origin", [])
            if (self.server.server_address[0] != "127.0.0.1"
                    or hosts not in ([f"localhost:{port}"], [f"127.0.0.1:{port}"])
                    or origins and origins != ["http://" + hosts[0]]):
                self._send_json({"error": "Local clients only"}, status=403)
                return
            if (len(self.headers.get_all("Content-Type", [])) != 1
                    or self.headers.get_content_type() != "application/json"
                    or "Content-Encoding" in self.headers):
                self._send_json({"error": "Expected JSON"}, status=415)
                return
            lengths = self.headers.get_all("Content-Length", [])
            if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                    or not re.fullmatch("[0-9]{1,10}", lengths[0])):
                self._send_json({"error": "Invalid request length"}, status=400)
                return
            size = int(lengths[0])
            if size > MAX_BYTES:
                self._send_json({"error": "Fixture file exceeds 1 MiB"}, status=413)
                return
            try:
                self.connection.settimeout(5)
                self._body_started = True
                raw = self.rfile.read(size)
                if len(raw) != size:
                    raise ValueError("Truncated request")
                result = check_policy(engine, parse_cases(raw))
            except (ValueError, TypeError, OSError, OverflowError, RecursionError):
                self._send_json({"error": "Invalid policy fixtures"}, status=400)
                return
            self._send_json(result)

        finally:
            # Windows can reset a connection with unread data before the
            # client sees an early rejection. Drain only a bounded prefix.
            if not self._body_started:
                try:
                    self.wfile.flush()
                    size = int(self.headers.get("Content-Length", "0"))
                    if 0 < size <= 65536:
                        self.connection.settimeout(0.1)
                        self.rfile.read(size)
                except (ValueError, OSError):
                    pass

    def do_GET(self) -> None:  # noqa: N802
        if not self._authorized():
            return
        path = urlparse(self.path).path
        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return

        assets = {"/dashboard.js":"text/javascript","/workspace.js":"text/javascript",
                  "/workspace.css":"text/css","/labels.json":"application/json"}
        if path in assets:
            body = WEB_INDEX.with_name(path[1:]).read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", assets[path]+"; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._apply_security_headers()
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/" or path == "/index.html":
            html = WEB_INDEX.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self._apply_security_headers()
            self.end_headers()
            self.wfile.write(html)
            return

        if path in ("/api/health", "/healthz"):
            self._send_json({"status": "ok", "service": "mcp-sentinel"})
            return

        if path == "/readyz":
            try:
                audit_check = AuditLedger().verify_chain().to_dict()
                ready = bool(audit_check["valid"])
                self._send_json(
                    {"ready": ready, "audit_chain_valid": ready, "events": audit_check["total_events"]},
                    status=200 if ready else 503,
                )
            except Exception as exc:
                self._send_json({"ready": False, "error": str(exc)}, status=503)
            return

        if path == "/api/enterprise/status":
            audit_check = AuditLedger().verify_chain().to_dict()
            banner = aggregate_subsystem_banner({"audit_ledger": "ok" if audit_check["valid"] else "degraded", "policy_engine": "ok", "pin_store": "ok"})
            self._send_json(
                {
                    "banner": banner,
                    "compliance_frameworks": len(COMPLIANCE_FRAMEWORK_CATALOG),
                    "vulnerability_sla_hours": VULNERABILITY_SLA_HOURS,
                    "tier_features": {k: sorted(v) for k, v in TIER_FEATURES.items()},
                }
            )
            return

        if path == "/api/compliance/crosswalk":
            self._send_json(generate_compliance_crosswalk())
            return

        if path == "/api/ciso/kpi":
            events = AuditLedger().list_events(limit=5000)
            drifts = len(ManifestPinStore().list_drifts(limit=500))
            blocked = sum(1 for e in events if e.get("decision") in ("DENY", "REQUIRE_HITL"))
            dlp_hits = sum(e["redacted_count"] for e in events)
            mean = sum(e["gateway_latency_ms"] for e in events) / max(1,len(events))
            self._send_json(build_ciso_kpi_summary(len(events), blocked, dlp_hits, drifts, avg_latency_ms=mean))
            return

        if path == "/openapi.json":
            spec_path = OPENAPI_SPEC
            if spec_path.exists():
                self._send_json(json.loads(spec_path.read_text(encoding="utf-8")))
            else:
                self._send_json({"error": "openapi_spec_missing"}, status=404)
            return

        if path == "/api/support-bundle":
            import os

            safe_env = {k: v for k, v in os.environ.items() if k.startswith("MCP_SENTINEL_")}
            self._send_json(collect_redacted_support_bundle(safe_env))
            return

        if path == "/api/scan":
            self._send_json(scan_local_clients())
            return

        if path == "/api/events":
            try:
                query = parse_qs(urlparse(self.path).query, keep_blank_values=True, max_num_fields=10)
                limit = int(query.get("limit", ["100"])[0])
                before = int(query["before"][0]) if "before" in query else None
                if not 1 <= limit <= 500 or (before is not None and not 1 <= before < 2**63):
                    raise ValueError
            except ValueError:
                self._send_json({"error":"invalid_page"}, status=400)
                return
            events = AuditLedger().list_events(limit=limit+1,before=before)
            self._send_json({"events":events[:limit],
                             "next_before":events[limit-1]["seq"] if len(events)>limit else None})
            return

        if path == "/api/audit/verify":
            ledger = AuditLedger()
            self._send_json(ledger.verify_chain().to_dict())
            return

        if path == "/api/pins":
            store = ManifestPinStore()
            self._send_json({"pins": store.list_pins(), "drifts": store.list_drifts(limit=50)})
            return

        if path == "/api/graph":
            g = build_quantai_reference_graph()
            opt = g.optimize_rbco_intervention()
            self._send_json({"graph": g.to_dict(), "optimization": opt, "data_label": "REFERENCE_MODEL"})
            return

        if path == "/api/eval":
            self._send_json(run_evaluation_suite(DEFAULT_SUITE, compare_baselines=True))
            return

        if path == "/api/governance/report":
            self._send_json(generate_evidence_bundle(DEFAULT_SUITE))
            return

        if path == "/api/approvals":
            self._send_json({"approvals": ApprovalQueue().list_requests(limit=50)})
            return

        if path == "/metrics":
            events = AuditLedger().list_events(limit=5000)
            pins_count = len(ManifestPinStore().list_pins())
            body = format_prometheus_metrics(events, pins_count=pins_count).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/overview":
            ledger = AuditLedger()
            pins = ManifestPinStore()
            scan = scan_local_clients()
            events = ledger.list_events(limit=25)
            audit_check = ledger.verify_chain().to_dict()
            self._send_json(
                {
                    "scan_summary": scan["summary"],
                    "servers": scan["servers"],
                    "pins_count": len(pins.list_pins()),
                    "drifts_count": len(pins.list_drifts(limit=100)),
                    "events_count": audit_check["total_events"],
                    "audit_intact": audit_check["valid"],
                    "recent_events": events,
                    "blocked_count": sum(1 for e in events if e["decision"] in ("DENY", "REQUIRE_HITL")),
                }
            )
            return

        self._send_json({"error": "Not found"}, status=404)

    def log_message(self, fmt: str, *args: Any) -> None:
        return  # Keep console clean


def run_server(host: str = "127.0.0.1", port: int = 8420, *, token_file: Path | None = None, policy_engine=None) -> None:
    if policy_engine is not None and token_file is None:
        raise ValueError("Local policy checks require a token file")
    if token_file is not None:
        if host not in {"127.0.0.1", "localhost"}:
            raise ValueError("Local authentication requires loopback")
        host = "127.0.0.1"
        read_ui_token(token_file)
    AuditLedger()  # Initialize WAL before parallel dashboard requests.
    httpd = ThreadingHTTPServer((host, port), SentinelAPIHandler)
    httpd.token_file = token_file
    httpd.policy_engine = policy_engine
    print(f"MCP Sentinel Command Center running at http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down MCP Sentinel Command Center.")
    finally:
        httpd.server_close()
