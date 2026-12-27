"""Tests for OAuth 2.1 + RFC 8707 verifier, rate limiter, kill switch & HTTP gateway."""

import threading
import time
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from sentinel_core.audit import AuditLedger
from sentinel_core.auth import OAuth2ResourceVerifier, build_rfc9728_metadata, mint_hs256_token
from sentinel_core.gateway import SentinelGatewayProcessor
from sentinel_core.http_gateway import make_http_gateway_handler
from sentinel_core.pinning import ManifestPinStore
from sentinel_core.ratelimit import KillSwitch, TokenBucketLimiter


def test_oauth_rfc8707_audience_expiry_and_revocation() -> None:
    secret = "test-secret-key-0123456789"
    verifier = OAuth2ResourceVerifier(secret, expected_audience="mcp://broker-prod")

    good = mint_hs256_token(secret, sub="agent:q1", aud="mcp://broker-prod", scopes=["mcp:tools:call"], jti="j1")
    res = verifier.verify_bearer(f"Bearer {good}", required_scope="mcp:tools:call")
    assert res.valid is True
    assert res.claims is not None and res.claims.sub == "agent:q1"

    wrong_aud = mint_hs256_token(secret, sub="agent:q1", aud="mcp://docs-read", jti="j2")
    assert verifier.verify_bearer(wrong_aud).reason == "rfc8707_audience_mismatch"

    expired = mint_hs256_token(secret, sub="agent:q1", aud="mcp://broker-prod", ttl_seconds=-120, jti="j3")
    assert verifier.verify_bearer(expired).reason == "token_expired"

    verifier.revoke("j1")
    assert verifier.verify_bearer(good).reason == "token_revoked"

    meta = build_rfc9728_metadata("mcp://broker-prod", ["https://sentinel.local"])
    assert meta["resource"] == "mcp://broker-prod"


def test_rate_limiter_and_kill_switch() -> None:
    rl = TokenBucketLimiter(rate_per_sec=1.0, burst=2)
    assert rl.allow("a", now=0.0)[0] is True
    assert rl.allow("a", now=0.0)[0] is True
    allowed, retry = rl.allow("a", now=0.0)
    assert allowed is False and retry > 0.0

    ks = KillSwitch()
    assert ks.is_halted("srv1") is False
    ks.halt("srv1")
    assert ks.is_halted("srv1") is True
    ks.resume("srv1")
    assert ks.is_halted("srv1") is False


def test_http_gateway_enforces_rfc8707_and_blocks_sensitive_args(tmp_path: Path) -> None:
    secret = "gw-secret-key-0123456789"
    db = tmp_path / "http_gw.db"
    proc = SentinelGatewayProcessor("broker", audit=AuditLedger(db), pin_store=ManifestPinStore(db))
    verifier = OAuth2ResourceVerifier(secret, expected_audience="mcp://broker")
    ks = KillSwitch()

    def fake_upstream(payload):
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"ok": True}}

    handler = make_http_gateway_handler(
        "broker", "http://unused", proc, verifier=verifier, kill_switch=ks, upstream_sender=fake_upstream
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        # Missing token -> 401
        conn.request("POST", "/", body='{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
        assert conn.getresponse().status == 401

        # Wrong audience -> 403
        bad_tok = mint_hs256_token(secret, sub="agent:x", aud="mcp://other")
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/",
            body='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ping","arguments":{}}}',
            headers={"Authorization": f"Bearer {bad_tok}", "Content-Type": "application/json"},
        )
        assert conn.getresponse().status == 403

        # Valid token & clean call -> 200
        good_tok = mint_hs256_token(secret, sub="agent:x", aud="mcp://broker")
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/",
            body='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ping","arguments":{"k":"v"}}}',
            headers={"Authorization": f"Bearer {good_tok}", "Content-Type": "application/json"},
        )
        assert conn.getresponse().status == 200

        # Valid token & sensitive path -> 403 blocked by policy
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/",
            body='{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}',
            headers={"Authorization": f"Bearer {good_tok}", "Content-Type": "application/json"},
        )
        assert conn.getresponse().status == 403

        # Kill switch -> 503
        ks.halt_all()
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/",
            body='{"jsonrpc":"2.0","id":5,"method":"tools/list"}',
            headers={"Authorization": f"Bearer {good_tok}", "Content-Type": "application/json"},
        )
        assert conn.getresponse().status == 503
    finally:
        httpd.shutdown()
        httpd.server_close()
