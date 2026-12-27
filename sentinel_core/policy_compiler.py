"""
RBCO-to-Policy Compiler.

Translates optimal graph intervention cuts produced by `SentinelGraph.optimize_rbco_intervention()`
directly into:
  1. Executable OPA/Rego policy files (`compiled_rbco.rego`)
  2. Structured JSON policy overrides consumable by `PolicyConfig`
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import utc_now_iso


def compile_rbco_to_rego(
    optimization_result: Dict[str, Any],
    package_name: str = "mcp.sentinel.compiled.rbco",
    mode: str = "require_hitl",
    out_path: Optional[Path] = None,
) -> str:
    """Compile RBCO-recommended edge cuts into a valid, human-readable OPA/Rego module."""
    if mode not in ("deny", "require_hitl"):
        raise ValueError("mode must be 'deny' or 'require_hitl'")

    cuts: List[Dict[str, Any]] = optimization_result.get("recommended_policy_cuts") or []
    base_risk = optimization_result.get("baseline_worst_case_risk", 0.0)
    res_risk = optimization_result.get("residual_worst_case_risk", 0.0)
    pct = optimization_result.get("risk_reduction_pct", 0.0)

    lines = [
        f"package {package_name}",
        "",
        f"# Auto-compiled by MCP Sentinel RBCO Policy Compiler at {utc_now_iso()}",
        f"# Baseline worst-case blast radius : {base_risk}",
        f"# Residual worst-case blast radius : {res_risk}  ({pct}% reduction)",
        "",
        "default allow := false",
        "",
    ]

    if not cuts:
        lines.append("# No additional cuts recommended within utility budget.")
    else:
        for idx, cut in enumerate(cuts, start=1):
            src = str(cut.get("src", "")).replace('"', '\\"')
            dst = str(cut.get("dst", "")).replace('"', '\\"')
            rule_id = f"rbco_cut_{idx}"
            lines.extend(
                [
                    f'{mode} contains "{rule_id}" if {{',
                    f'    input.flow.source == "{src}"',
                    f'    input.flow.target == "{dst}"',
                    "}",
                    "",
                ]
            )

    lines.extend(
        [
            "allow if {",
            f"    count({mode}) == 0",
            "}",
            "",
        ]
    )
    rego = "\n".join(lines)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rego, encoding="utf-8")
    return rego


def compile_rbco_to_denied_tools(optimization_result: Dict[str, Any]) -> List[str]:
    """Extract target tool identifiers from RBCO cuts for direct PolicyConfig enforcement."""
    tools: List[str] = []
    for cut in optimization_result.get("recommended_policy_cuts") or []:
        dst = str(cut.get("dst", ""))
        if dst.startswith("tool:"):
            tools.append(dst.split(":", 1)[1])
        elif dst:
            tools.append(dst)
    return sorted(set(tools))
