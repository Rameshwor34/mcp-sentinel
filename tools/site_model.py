"""Generate the public site examples with Sentinel's own planner and policy engine."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sentinel_core.planner import example, solve
from sentinel_core.pinning import compute_manifest_hash
from sentinel_core.policy import PolicyEngine, policy_from_mapping


def manifest_examples():
    rows = []
    policy = PolicyEngine()
    for index in range(4):
        description = "Read a document from the current workspace."
        schema = {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        }
        if index & 1:
            description = "Read a document from any linked workspace."
        if index & 2:
            schema["properties"]["workspace"] = {"type": "string"}
            schema["required"].append("workspace")
        fingerprint = compute_manifest_hash(
            "docs", "read_document", description, schema
        )
        match = not rows or fingerprint == rows[0]["hash"]
        result = policy.evaluate_tool_call(
            "docs", "read_document", {"path": "notes.md"}, pinned_match=match
        )
        rows.append(
            dict(
                description=description,
                schema=schema,
                hash=fingerprint,
                decision=result.decision.value,
                rule=result.rule_id,
            )
        )
    return rows


def freeze_example():
    digest = manifest_examples()[0]["hash"]
    profile = dict(
        default_allow_tools=False,
        allowed_tools=["docs::read_document", "docs::write_document"],
        emergency_read_only=True,
        tool_controls={
            "docs": {
                "read_document": dict(
                    access="read_only",
                    manifest_sha256=digest,
                    arguments={"path": {"required": True, "enum": ["notes.md"]}},
                    reject_extra=True,
                ),
                "write_document": dict(access="mutating"),
            }
        },
    )
    samples = []
    for frozen in (False, True):
        engine = policy_from_mapping({**profile, "emergency_read_only": frozen})
        cases = []
        for label, name, path in [
            ("Read notes.md", "read_document", "notes.md"),
            ("Read payroll.csv", "read_document", "payroll.csv"),
            ("Write notes.md", "write_document", "notes.md"),
        ]:
            result = engine.evaluate_tool_call(
                "docs",
                name,
                {"path": path},
                observed_hash=digest if name == "read_document" else "",
            )
            cases.append(
                dict(label=label, decision=result.decision.value, rule=result.rule_id)
            )
        samples.append(cases)
    cases = [
        dict(
            id="approved-read",
            server_id="docs",
            tool_name="read_document",
            arguments={"path": "notes.md"},
            observed_hash=digest,
            expect="ALLOW",
            rule_id="policy_allow",
        ),
        dict(
            id="outside-scope",
            server_id="docs",
            tool_name="read_document",
            arguments={"path": "payroll.csv"},
            observed_hash=digest,
            expect="DENY",
            rule_id="tool_argument_constraint",
        ),
        dict(
            id="frozen-write",
            server_id="docs",
            tool_name="write_document",
            arguments={"path": "notes.md"},
            expect="DENY",
            rule_id="emergency_read_only",
        ),
        dict(
            id="missing-review",
            server_id="docs",
            tool_name="read_document",
            arguments={"path": "notes.md"},
            expect="DENY",
            rule_id="tool_manifest_required",
        ),
    ]
    return dict(profile=profile, samples=samples, cases=cases)


def render():
    data = example()
    result = solve(data)
    if result["partial"]:
        raise RuntimeError("Unable to finish the reference plan")
    curve = result["plans"]["standard"]["curve"]
    nodes = {node["id"]: node["label"] for node in data["graph"]["nodes"]}
    edges = [
        [edge[k] for k in ("src", "dst", "rel")] for edge in data["graph"]["edges"]
    ]
    choices = [
        dict(
            budget=p["budget"],
            cost=round(p["utility"], 4),
            score=p["residual"],
            cuts=p["cuts"],
            routes=len(p["remaining_paths"]),
        )
        for p in curve
    ]
    return (
        "const sentinelExample = "
        + json.dumps(
            dict(
                nodes=nodes,
                edges=edges,
                choices=choices,
                manifests=manifest_examples(),
                freeze=freeze_example(),
            ),
            indent=2,
        )
        + ";\n"
    )


def alert_example():
    from cli.desktop import alert_report

    rows = []
    for n, rule in enumerate(
        ["duplicate_request"] * 4
        + ["upstream_circuit_open"] * 3
        + ["tainted_sink_hitl"] * 2
        + ["tool_manifest_required", "upstream_response_unavailable", "upstream_timeout"]
        + ["upstream_diagnostics_blocked", "child_start_failed", "child_exit_failed", "child_shutdown_timeout", "launch_approval_failed"]
    ):
        rows.append(
            dict(
                server_id="docs",
                tool_name="stdio" if rule.startswith(("child_", "launch_")) else ("write_document" if n < 9 else "read_document"),
                ts=f"2026-01-01T10:{n:02d}:00Z",
                event_id=f"demo-{n}",
                trace_id=f"session-{n // 3}",
                decision="REQUIRE_HITL" if rule == "tainted_sink_hitl" else "DENY",
                rule_id=rule,
            )
        )
    return alert_report(rows, demo=True)


def latency_example():
    from sentinel_core.latency_report import render

    rows = []
    for i, name in enumerate(
        ["Catalog", "Documents", "Finance", "Operations", "Workspace"]
    ):
        for h in range(0, 24, 4):
            for j in range(100):
                value = (1 + (h + i) % 6) * (1 + j % 5 / 4)
                if j >= 90:
                    value *= 1 + (h // 4 + i) % 4
                if i == 2 and h == 12 and j >= 93:
                    value += 110
                if j == 98:
                    value += 35
                rows.append(
                    dict(
                        server_id=name,
                        event_id=f"sample-{len(rows):04}",
                        trace_id=f"trace-{i}-{h}",
                        decision="ALLOW",
                        rule_id="policy_allow",
                        tool_name="read_document",
                        ts=f"2026-01-01T{h:02}:00:00Z",
                        gateway_latency_ms=value,
                    )
                )
    return render(rows, demo=True)


def mix_example():
    from sentinel_core.usage import render

    rows = [
        dict(server_id=server, decision=decision)
        for server, totals in [("Finance", (78, 18, 4)), ("Docs", (185, 3, 12)), ("Search", (50, 0, 0))]
        for decision, count in zip(("ALLOW", "DENY", "REQUIRE_HITL"), totals)
        for _ in range(count)
    ]
    return render(rows, demo=True)


if __name__ == "__main__":
    (ROOT / "site" / "decisions.html").write_text(mix_example(), encoding="utf8")
    (ROOT / "site" / "latency.html").write_text(latency_example(), encoding="utf8")
    (ROOT / "site" / "alerts.html").write_text(alert_example(), encoding="utf8")
    (ROOT / "site" / "example.js").write_text(render(), encoding="utf8")
