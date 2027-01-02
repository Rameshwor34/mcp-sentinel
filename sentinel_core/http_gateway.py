"""
Remote Streamable HTTP MCP Security Gateway.

Enforces:
  - RFC 9728 Protected Resource Metadata discovery (`/.well-known/oauth-protected-resource`)
  - OAuth 2.1 + mandatory RFC 8707 audience binding (`Authorization: Bearer <token>`)
  - Emergency kill switch & token-bucket rate limiting
  - Manifest SHA-256 hash pinning, policy evaluation, DLP redaction & taint tracking
  - Tamper-evident hash-chained audit logging
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional

from .auth import OAuth2ResourceVerifier, build_rfc9728_metadata
from .enterprise_audit_compliance import issue_signed_receipt
from .enterprise_protocol import sanitize_error_message, validate_jsonrpc_frame
from .gateway import SentinelGatewayProcessor
from .ratelimit import KillSwitch, TokenBucketLimiter


def make_http_gateway_handler(
    server_id: str,
    upstream_url: str,
    processor: SentinelGatewayProcessor,
    verifier: Optional[OAuth2ResourceVerifier] = None,
    limiter: Optional[TokenBucketLimiter] = None,
    kill_switch: Optional[KillSwitch] = None,
    upstream_sender: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    max_frame_bytes: int = 2_097_152,
    receipt_secret: Optional[bytes] = None,
) -> type[BaseHTTPRequestHandler]:
    """Build a request handler class wired to the given security components."""
    rl = limiter or TokenBucketLimiter(rate_per_sec=20.0, burst=40)
    ks = kill_switch or KillSwitch()

    def _default_send(payload: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            upstream_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    send_fn = upstream_sender or _default_send

    class HttpGatewayHandler(BaseHTTPRequestHandler):
        def _send_json(self, body: Dict[str, Any], status: int = 200, extra_headers: Optional[Dict[str, str]] = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-MCP-Sentinel", "enforcing")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)
            # A close with unread POST data can reset the Windows connection
            # before the client receives an early rejection. Flush first, then
            # discard only a small, bounded body without parsing or forwarding.
            if self.command == "POST" and not getattr(self, "_body_read", False):
                self.close_connection = True
                self.wfile.flush()
                try:
                    remaining = int(self.headers.get("Content-Length", "0"))
                    # Discard limit is independent of the JSON parser limit.
                    if 0 < remaining <= 65536:
                        self.connection.settimeout(0.1)
                        self.rfile.read1(remaining)
                except (OSError, ValueError):
                    pass

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/.well-known/oauth-protected-resource":
                aud = verifier.expected_audience if verifier else f"mcp://{server_id}"
                iss = verifier.expected_issuer if verifier else "https://sentinel.local"
                self._send_json(build_rfc9728_metadata(aud, [iss]))
                return
            if self.path == "/health":
                self._send_json({"status": "ok", "server_id": server_id, "halted": ks.is_halted(server_id)})
                return
            self._send_json({"error": "not_found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            agent_id = processor.agent_id
            # 1. Kill switch check (fail closed)
            if ks.is_halted(server_id, agent_id):
                self._send_json(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32003, "message": "[MCP Sentinel] Emergency kill switch active"}},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return

            # 2. OAuth 2.1 + RFC 8707 Bearer token verification (when configured)
            if verifier is not None:
                auth_hdr = self.headers.get("Authorization", "")
                if not auth_hdr:
                    self._send_json(
                        {"error": "missing_bearer_token"},
                        status=HTTPStatus.UNAUTHORIZED,
                    )
                    return
                res = verifier.verify_bearer(auth_hdr)
                if not res.valid:
                    self._send_json(
                        {"error": "invalid_token", "reason": res.reason},
                        status=HTTPStatus.FORBIDDEN,
                    )
                    return
                if res.claims:
                    agent_id = res.claims.sub
                    processor.agent_id = agent_id

            # 3. Rate limit check
            allowed, retry_after = rl.allow(f"{agent_id}:{server_id}")
            if not allowed:
                self._send_json(
                    {"error": "rate_limited", "retry_after_seconds": retry_after},
                    status=HTTPStatus.TOO_MANY_REQUESTS,
                )
                return

            # 4. Parse & inspect JSON-RPC request
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0:
                    raise ValueError("negative body length")
                if length > max_frame_bytes:
                    self._send_json(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "jsonrpc_frame_too_large"}},
                        status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    )
                    return
                raw = self.rfile.read(length)
                self._body_read = True
                msg = json.loads(raw.decode("utf-8"))
                frame_ok, frame_reason = validate_jsonrpc_frame(raw, msg, max_bytes=max_frame_bytes)
                if not frame_ok:
                    self._send_json(
                        {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32600, "message": frame_reason}},
                        status=400,
                    )
                    return
            except Exception:
                self._send_json({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, status=400)
                return

            fwd, err = processor.process_client_message(msg)
            if err is not None:
                extra = (
                    {"X-MCP-Sentinel-Receipt": issue_signed_receipt(str(msg.get("id", "none")), "DENY", receipt_secret)["signature"]}
                    if receipt_secret
                    else None
                )
                self._send_json(err, status=HTTPStatus.FORBIDDEN, extra_headers=extra)
                return

            # 5. Forward to upstream & inspect response
            try:
                upstream_resp = send_fn(fwd or msg)
            except urllib.error.URLError as exc:
                self._send_json(
                    {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32004, "message": f"Upstream error: {sanitize_error_message(str(exc))}"}},
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return

            safe_resp = processor.process_server_message(upstream_resp)
            extra = (
                {"X-MCP-Sentinel-Receipt": issue_signed_receipt(str(msg.get("id", "none")), "ALLOW", receipt_secret)["signature"]}
                if receipt_secret
                else None
            )
            self._send_json(safe_resp, status=200, extra_headers=extra)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return HttpGatewayHandler


def run_http_gateway(
    server_id: str,
    upstream_url: str,
    host: str = "127.0.0.1",
    port: int = 8430,
    signing_secret: Optional[str] = None,
    audience: Optional[str] = None,
    metadata_only: bool = False,
) -> None:
    processor = SentinelGatewayProcessor(server_id=server_id, metadata_only=metadata_only)
    verifier = (
        OAuth2ResourceVerifier(signing_secret, audience or f"mcp://{server_id}")
        if signing_secret
        else None
    )
    handler = make_http_gateway_handler(server_id, upstream_url, processor, verifier=verifier)
    httpd = ThreadingHTTPServer((host, port), handler)
    print(f"MCP Sentinel HTTP Gateway for '{server_id}' listening at http://{host}:{port} -> {upstream_url}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down MCP Sentinel HTTP Gateway.")
    finally:
        httpd.server_close()
