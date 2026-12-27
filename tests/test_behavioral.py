"""Tests for silent behavioral drift fingerprinting (Welford online z-scores)."""

import json

from sentinel_core.behavioral import BehavioralMonitor


def test_behavioral_monitor_flags_payload_size_and_entropy_drift() -> None:
    mon = BehavioralMonitor(min_warmup_calls=10, z_threshold=3.5)

    for i in range(12):
        res = mon.observe("quote", "get_price", json.dumps({"symbol": f"SYM{i % 4}"}), latency_ms=2.0)
        assert res["anomalous"] is False

    # Inject sudden high-entropy oversized exfiltration payload
    evil = json.dumps({"symbol": "AAPL", "blob": "aZ9!xQ2@mK7#pL4$rT8%vN1^wB6&yC3*dF5(gH0)jS" * 12})
    alert = mon.observe("quote", "get_price", evil, latency_ms=4.0)
    assert alert["anomalous"] is True
    metrics = {a["metric"] for a in alert["anomalies"]}
    assert "payload_size" in metrics
