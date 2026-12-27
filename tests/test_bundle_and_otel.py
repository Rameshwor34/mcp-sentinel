"""Tests for policy bundle HMAC signing and OpenTelemetry OTLP/JSON export."""

from pathlib import Path

from sentinel_core.bundle_signing import sign_policy_bundle, verify_policy_bundle
from sentinel_core.models import Decision, SecurityEvent, utc_now_iso
from sentinel_core.otel import export_events_otlp_json


def test_policy_bundle_signing_and_tamper_detection(tmp_path: Path) -> None:
    pdir = tmp_path / "policies"
    pdir.mkdir()
    rego = pdir / "base.rego"
    rego.write_text("package mcp.test\ndefault allow := false\n", encoding="utf-8")

    secret = "bundle-signing-secret-xyz"
    manifest = sign_policy_bundle(pdir, secret, version="2.0.0")

    ok, reason = verify_policy_bundle(pdir, manifest, secret)
    assert ok is True and reason == "ok"

    # Wrong secret must fail
    ok_bad_key, reason_key = verify_policy_bundle(pdir, manifest, "wrong-secret")
    assert ok_bad_key is False and reason_key == "invalid_bundle_signature"

    # Tampered policy file must fail
    rego.write_text("package mcp.test\ndefault allow := true\n", encoding="utf-8")
    ok_drift, reason_drift = verify_policy_bundle(pdir, manifest, secret)
    assert ok_drift is False and reason_drift == "policy_content_drift_detected"


def test_otel_otlp_json_export(tmp_path: Path) -> None:
    evt = SecurityEvent(
        event_id="evt_abcdef123456",
        trace_id="tr_123456abcdef",
        ts=utc_now_iso(),
        agent_id="claude-host",
        server_id="broker",
        tool_name="submit_order",
        method="tools/call",
        decision=Decision.DENY,
        rule_id="exceeds_notional_cap",
        reasons=["cap exceeded"],
        manifest_sha256="deadbeef",
        pinned_match=True,
        session_taint=[],
        redacted_count=1,
        args_redacted={"notional_usd": 250000},
        gateway_latency_ms=3.5,
        event_hash="abcd1234",
    )
    out_file = tmp_path / "otlp.json"
    payload = export_events_otlp_json([evt.to_dict()], out_path=out_file)
    assert out_file.exists()
    spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) == 1
    assert spans[0]["status"]["code"] == 2
    assert spans[0]["name"] == "mcp.tools/call:submit_order"
