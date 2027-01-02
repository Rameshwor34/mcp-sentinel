"""Export only the bundled fictional graph and a projection of the local solver results."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sentinel_core.planner import example, solve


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
        + json.dumps(dict(nodes=nodes, edges=edges, choices=choices), indent=2)
        + ";\n"
    )


if __name__ == "__main__":
    (ROOT / "site" / "example.js").write_text(render(), encoding="utf8")
