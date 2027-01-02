"""Generate the public site examples with Sentinel's own planner and policy engine."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sentinel_core.planner import example, solve
from sentinel_core.pinning import compute_manifest_hash
from sentinel_core.policy import PolicyEngine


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
                nodes=nodes, edges=edges, choices=choices, manifests=manifest_examples()
            ),
            indent=2,
        )
        + ";\n"
    )


if __name__ == "__main__":
    (ROOT / "site" / "example.js").write_text(render(), encoding="utf8")
