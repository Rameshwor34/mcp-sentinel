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

from copy import copy
import ipaddress
import json
import socket
import signal
import ssl
import threading
import uuid
import urllib.request
from urllib.error import URLError
from urllib.parse import urlsplit
from http import HTTPStatus
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional

from .delivery import Delivery
from .models import Decision
from .auth import OAuth2ResourceVerifier, build_rfc9728_metadata
from .enterprise_audit_compliance import issue_signed_receipt
from .enterprise_protocol import build_custom_ca_context, decode_frame
from .dlp import DEFAULT
from .gateway import SentinelGatewayProcessor
from .ratelimit import KillSwitch, TokenBucketLimiter


def listener_host(host, secret):
    """Resolve localhost without DNS and require authentication off loopback."""
    if host.lower() == "localhost":
        host = "127.0.0.1"
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if not local and (not secret or len(secret.strip().encode("utf8")) < 32):
        raise ValueError("Network listeners require a signing secret of at least 32 bytes")
    return host


class GatewayServer(ThreadingHTTPServer):
    """Reserve a worker before creating a thread. Drain admitted calls on close."""

    def __init__(self, address, handler, *, max_connections=64, idle_seconds=15, drain_seconds=30):
        if not 1 <= max_connections <= 4096 or not 1 <= idle_seconds <= 600 or not 0 <= drain_seconds <= 3600:
            raise ValueError("Invalid connection limits")
        self.limit = max_connections
        self.idle_seconds = idle_seconds
        self.drain_seconds = drain_seconds
        self.condition = threading.Condition()
        self.active = 0
        self.rejected = 0
        self.draining = False
        super().__init__(address, handler)

    def capacity(self):
        with self.condition:
            return dict(active=self.active, limit=self.limit, rejected=self.rejected, draining=self.draining)

    def process_request(self, request, client_address):
        with self.condition:
            busy = self.draining or self.active >= self.limit
            if busy:
                self.rejected += 1
            else:
                self.active += 1
        if busy:
            try:
                request.setblocking(False)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
                                b"Content-Length: 0\r\nRetry-After: 1\r\n\r\n")
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            request.settimeout(self.idle_seconds)
            super().process_request(request, client_address)
        except Exception:
            self.release_slot()
            raise

    def release_slot(self):
        with self.condition:
            self.active -= 1
            self.condition.notify_all()

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.release_slot()

    def server_close(self):
        with self.condition:
            self.draining = True
            self.condition.notify_all()
        super().server_close()
        with self.condition:
            self.condition.wait_for(lambda: self.active == 0, self.drain_seconds)


class IPv6Gateway(GatewayServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(self.server_address[0] != '::' or not socket.has_dualstack_ipv6()))
        super().server_bind()


def gateway_server(host, port, handler, **limits):
    server = IPv6Gateway if ":" in host else GatewayServer
    return server((host, port), handler, **limits)


def trusted_request(server, headers, authenticated):
    hosts = headers.get_all("Host", [])
    origins = headers.get_all("Origin", [])
    if len(hosts) != 1 or not hosts[0] or len(origins) > 1:
        return False
    address, port = server.server_address[:2]
    if not ipaddress.ip_address(address).is_loopback:
        return authenticated and not origins
    literal = f"[{address}]" if ":" in address else address
    names = {literal, "localhost"}
    allowed = {f"{name}:{port}" for name in names}
    if port == 80:
        allowed.update(names)
    authority = hosts[0].lower()
    return authority in allowed and (not origins or origins[0].lower() == "http://" + authority)


class FixedUpstream(urllib.request.HTTPRedirectHandler):
    """Do not present client certificates or forward tool arguments on redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def upstream_context(url, ca_bundle=None, client_cert=None, client_key=None, tls13_only=False):
    target = urlsplit(url)
    if target.scheme not in {"http", "https"} or not target.hostname or target.username is not None:
        raise ValueError("Expected HTTP(S) endpoint without credentials")
    if target.scheme != "https":
        if ca_bundle or client_cert or client_key or tls13_only:
            raise ValueError("TLS settings require an HTTPS endpoint")
        return None
    if bool(client_cert) != bool(client_key):
        raise ValueError("Provide both certificate and key")
    context = build_custom_ca_context(ca_bundle) if ca_bundle else ssl.create_default_context()
    if tls13_only:
        if not ssl.HAS_TLSv1_3:
            raise ValueError("TLS 1.3 unavailable")
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    if client_cert:
        context.load_cert_chain(client_cert, client_key, password=lambda: b"")
    return context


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
    max_agents: int = 1024,
    tls_context: Optional[ssl.SSLContext] = None,
    delivery: Optional[Delivery] = None,
    upstream_timeout: int = 15,
) -> type[BaseHTTPRequestHandler]:
    """Build a request handler class wired to the given security components."""
    if not 1 <= upstream_timeout <= 600:
        raise ValueError("Invalid upstream timeout")
    rl = limiter or TokenBucketLimiter(rate_per_sec=20.0, burst=40)
    ks = kill_switch or KillSwitch()

    # Share the pin store and audit ledger. Keep manifest reviews and taint per
    # verified subject, without evicting an agent's taint on capacity pressure.
    state_lock = threading.Lock()
    agents: dict[str, SentinelGatewayProcessor] = {}

    def for_agent(subject: str):
        if verifier is None:
            return processor
        with state_lock:
            if subject not in agents:
                if len(agents) >= max_agents:
                    return None
                session = copy(processor)
                session.review = type(processor.review)()
                session.agent_id = subject
                session.trace_id = "tr_" + uuid.uuid4().hex[:12]
                session.taint_sources = list(processor.taint_sources)
                agents[subject] = session
            return agents[subject]

    if tls_context is not None and urlsplit(upstream_url).scheme != "https":
        raise ValueError("TLS settings require HTTPS")
    opener = urllib.request.build_opener(FixedUpstream(), urllib.request.HTTPSHandler(context=tls_context))

    def identity_only(headers):
        values = headers.get_all("Content-Encoding", [])
        return not values or (len(values) == 1 and values[0].strip().lower() == "identity")

    def body_length(headers, *, response=False):
        lengths = headers.get_all("Content-Length", [])
        transfers = headers.get_all("Transfer-Encoding", [])
        if transfers and (not response or lengths or len(transfers) != 1
                          or transfers[0].lower() != "chunked"):
            raise ValueError("ambiguous transfer encoding")
        if response and not lengths:
            return None
        if len(lengths) != 1:
            raise ValueError("expected one length")
        value = lengths[0].strip(" \t")
        if not value.isascii() or not value.isdecimal():
            raise ValueError("invalid length")
        return int(value)

    def _default_send(payload: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            upstream_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=upstream_timeout) as resp:
            if not identity_only(resp.headers):
                raise ValueError("unsupported compression")
            declared = body_length(resp.headers, response=True)
            if declared is not None and declared > max_frame_bytes:
                raise ValueError("response too large")
            raw = resp.read(max_frame_bytes + 1)
            if declared is not None and len(raw) != declared:
                raise ValueError("incomplete response")
            if len(raw) > max_frame_bytes:
                raise ValueError("response too large")
            return decode_frame(raw, max_frame_bytes)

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
            if not trusted_request(self.server, self.headers, verifier is not None):
                self._send_json({"error": "untrusted_host_or_origin"}, status=403)
                return
            if self.path == "/.well-known/oauth-protected-resource":
                aud = verifier.expected_audience if verifier else f"mcp://{server_id}"
                iss = verifier.expected_issuer if verifier else "https://sentinel.local"
                self._send_json(build_rfc9728_metadata(aud, [iss]))
                return
            if self.path == "/health":
                health = {"status": "ok", "server_id": server_id, "halted": ks.is_halted(server_id)}
                if isinstance(self.server, GatewayServer):
                    health["connections"] = self.server.capacity()
                self._send_json(health)
                return
            self._send_json({"error": "not_found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            if not trusted_request(self.server, self.headers, verifier is not None):
                self._send_json({"error": "untrusted_host_or_origin"}, status=403)
                return
            agent_id = processor.agent_id
            # 1. Kill switch check (fail closed)
            if ks.is_halted(server_id):
                self._send_json(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32003, "message": "[MCP Sentinel] Emergency kill switch active"}},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return

            # 2. OAuth 2.1 + RFC 8707 Bearer token verification (when configured)
            if verifier is not None:
                auth_hdr = self.headers.get("Authorization", "")
                if len(self.headers.get_all("Authorization", [])) != 1 or not auth_hdr.lower().startswith("bearer "):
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
                if not res.claims or not res.claims.sub.strip():
                    self._send_json({"error": "missing_subject"}, status=403)
                    return
                agent_id = res.claims.sub

            if ks.is_halted(server_id, agent_id):
                self._send_json({"error": "emergency_halt"}, status=503)
                return
            session = for_agent(agent_id)
            if session is None:
                self._send_json({"error": "agent_capacity"}, status=503)
                return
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
                length = body_length(self.headers)
                if not identity_only(self.headers):
                    self._send_json({"error":"unsupported_content_encoding"},status=415)
                    return
                if length > max_frame_bytes:
                    self._send_json(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "jsonrpc_frame_too_large"}},
                        status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    )
                    return
                raw = self.rfile.read(length)
                self._body_read = True
                if len(raw) != length:
                    raise ValueError("incomplete request")
                msg = decode_frame(raw, max_frame_bytes)
            except Exception:
                self._send_json({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, status=400)
                return

            if msg.get("method") == "tools/call":
                params = msg.get("params")
                if (not isinstance(params, dict) or not isinstance(params.get("name"), str)
                        or not params["name"].strip() or not isinstance(params.get("arguments", {}), dict)):
                    self._send_json({"jsonrpc":"2.0","id":msg.get("id"),"error":{"code":-32602,"message":"Invalid tool parameters"}},status=400)
                    return
            with state_lock:
                fwd, err = session.process_client_message(msg)
            if err is not None:
                extra = (
                    {"X-MCP-Sentinel-Receipt": issue_signed_receipt(str(msg.get("id", "none")), "DENY", receipt_secret)["signature"]}
                    if receipt_secret
                    else None
                )
                self._send_json(err, status=HTTPStatus.FORBIDDEN, extra_headers=extra)
                return

            if delivery is not None:
                keys = self.headers.get_all("Idempotency-Key", []) if msg.get("method") == "tools/call" else None
                ticket, reason = delivery.begin(agent_id, server_id, keys)
                if reason:
                    status = {"duplicate_request":409,"invalid_idempotency_key":400}.get(reason,503)
                    with state_lock:
                        event = session._log_decision("gateway/delivery", msg.get("method","response"),
                            Decision.DENY, reason, ["Stopped before upstream delivery"], 0.0)
                    self._send_json(session._rpc_error(msg,-32012,reason,{"rule_id":reason,"event_id":event.event_id}),status=status)
                    return
            success = False
            # 5. Forward to upstream & inspect response
            try:
                upstream_resp = send_fn(fwd or msg)
                if upstream_sender is not None:
                    encoded = json.dumps(upstream_resp, ensure_ascii=False, allow_nan=False).encode("utf8")
                    upstream_resp = decode_frame(encoded, max_frame_bytes)
                if "method" in upstream_resp or upstream_resp.get("id") != msg.get("id"):
                    raise ValueError("unexpected upstream message")
                success = True
            except (ValueError, TypeError, OSError, RecursionError, HTTPException) as exc:
                timed_out = isinstance(exc.reason if isinstance(exc, URLError) else exc, TimeoutError)
                rule = "upstream_timeout" if timed_out else "upstream_response_unavailable"
                with state_lock:
                    event = session._log_decision(
                        "gateway/delivery", msg.get("method", "response"), Decision.DENY,
                        rule, ["No usable upstream response"], 0.0,
                    )
                self._send_json(
                    session._rpc_error(msg, -32004, "Invalid or unavailable upstream response",
                                       {"rule_id": event.rule_id, "event_id": event.event_id}),
                    status=HTTPStatus.GATEWAY_TIMEOUT if timed_out else HTTPStatus.BAD_GATEWAY,
                )
                return

            finally:
                if delivery is not None:
                    delivery.finish(ticket, success)

            with state_lock:
                safe_resp = session.process_server_message(upstream_resp)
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
    tls_context: Optional[ssl.SSLContext] = None,
    policy=None,
    redactor=DEFAULT,
    require_idempotency=False,
    circuit_breaker=False,
    max_connections=64, idle_seconds=15, drain_seconds=30, upstream_timeout=15,
) -> None:
    host = listener_host(host, signing_secret)
    processor = SentinelGatewayProcessor(server_id=server_id, metadata_only=metadata_only, policy=policy, redactor=redactor)
    verifier = (
        OAuth2ResourceVerifier(signing_secret, audience or f"mcp://{server_id}")
        if signing_secret
        else None
    )
    delivery = Delivery(processor.audit.db_path, require_idempotency, circuit_breaker)
    handler = make_http_gateway_handler(server_id, upstream_url, processor, verifier=verifier,
        tls_context=tls_context, upstream_timeout=upstream_timeout, delivery=delivery if require_idempotency or circuit_breaker else None)
    httpd = gateway_server(host, port, handler, max_connections=max_connections,
                           idle_seconds=idle_seconds, drain_seconds=drain_seconds)
    authority = f"[{host}]" if ":" in host else host
    print(f"MCP Sentinel HTTP Gateway for '{server_id}' listening at http://{authority}:{httpd.server_port}")
    stopping = False
    handlers = {}

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    try:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                handlers[sig] = signal.signal(sig, stop)
        httpd.timeout = 0.25
        while not stopping:
            httpd.handle_request()
    finally:
        for sig, original in handlers.items():
            signal.signal(sig, original)
        httpd.server_close()
