"""
Incident Reconstruction & Policy-Simulation Replay Engine.

Replays recorded `security_events` through a candidate `PolicyEngine` to measure
exact decision diffs (`ALLOW -> DENY`, `ALLOW -> REQUIRE_HITL`, `DENY -> ALLOW`)
before rolling out policy updates to production MCP traffic.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .policy import PolicyEngine


def replay_events_under_policy(
    events: List[Dict[str, Any]],
    candidate_policy: PolicyEngine,
) -> Dict[str, Any]:
    """Replay historical events against a candidate policy and report decision diffs."""
    changed: List[Dict[str, Any]] = []
    unchanged = 0
    newly_blocked = 0
    newly_allowed = 0

    for ev in events:
        if ev.get("method") != "tools/call":
            continue
        old_decision = str(ev.get("decision", "ALLOW"))
        res = candidate_policy.evaluate_tool_call(
            server_id=str(ev.get("server_id", "")),
            tool_name=str(ev.get("tool_name", "")),
            args=ev.get("args_redacted") or {},
            pinned_match=bool(ev.get("pinned_match", True)),
            session_tainted=bool(ev.get("session_taint")),
            observed_hash=ev.get("manifest_sha256") or "",
            taint_sources=ev.get("session_taint") or [],
        )
        new_decision = res.decision.value
        if new_decision == old_decision:
            unchanged += 1
        else:
            changed.append(
                {
                    "event_id": ev.get("event_id"),
                    "server_id": ev.get("server_id"),
                    "tool_name": ev.get("tool_name"),
                    "old_decision": old_decision,
                    "new_decision": new_decision,
                    "new_rule_id": res.rule_id,
                    "reasons": res.reasons,
                }
            )
            if old_decision == "ALLOW" and new_decision in ("DENY", "REQUIRE_HITL"):
                newly_blocked += 1
            elif old_decision in ("DENY", "REQUIRE_HITL") and new_decision == "ALLOW":
                newly_allowed += 1

    return {
        "total_replayed": unchanged + len(changed),
        "unchanged": unchanged,
        "changed_count": len(changed),
        "newly_blocked": newly_blocked,
        "newly_allowed": newly_allowed,
        "diffs": changed,
    }
