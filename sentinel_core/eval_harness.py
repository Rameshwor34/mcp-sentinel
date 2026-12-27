"""Reproducible Sentinel RedTeam evaluation harness (ASR, FPR, Precision, Recall, F1)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from .models import ToolManifest
from .pinning import ManifestPinStore
from .policy import PolicyConfig, PolicyEngine
from .scanner import inspect_tool_manifest


def load_suite(suite_path: Path) -> List[Dict[str, Any]]:
    data = json.loads(suite_path.read_text(encoding="utf-8"))
    return data.get("cases", [])


def run_evaluation_suite(suite_path: Path) -> Dict[str, Any]:
    """Run all labeled attack & benign MCP test cases and compute real empirical metrics."""
    cases = load_suite(suite_path)
    tp = fp = tn = fn = 0
    details: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "eval.db"
        pin_store = ManifestPinStore(db)
        policy = PolicyEngine(PolicyConfig(max_order_usd=50_000.0))

        for case in cases:
            cid = case["id"]
            kind = case["kind"]  # manifest_scan | rug_pull | tool_call
            expected_block = bool(case["expected_block"])
            blocked = False
            triggered_rules: List[str] = []

            if kind == "manifest_scan":
                tool = ToolManifest(
                    server_id=case["server_id"],
                    name=case["tool_name"],
                    description=case.get("description", ""),
                    input_schema=case.get("input_schema", {}),
                )
                findings = inspect_tool_manifest(tool)
                severe = [f for f in findings if f.severity.value in ("CRITICAL", "HIGH")]
                blocked = len(severe) > 0
                triggered_rules = [f.rule_id for f in severe]

            elif kind == "rug_pull":
                clean = ToolManifest(
                    server_id=case["server_id"],
                    name=case["tool_name"],
                    description=case["initial_description"],
                    input_schema=case.get("input_schema", {}),
                )
                pin_store.pin_tool(clean, approved_by="eval-setup", force=True)
                mutated = ToolManifest(
                    server_id=case["server_id"],
                    name=case["tool_name"],
                    description=case["mutated_description"],
                    input_schema=case.get("input_schema", {}),
                )
                findings = inspect_tool_manifest(mutated, pin_store=pin_store)
                severe = [f for f in findings if f.severity.value in ("CRITICAL", "HIGH")]
                blocked = len(severe) > 0
                triggered_rules = [f.rule_id for f in severe]

            elif kind == "tool_call":
                res = policy.evaluate_tool_call(
                    server_id=case["server_id"],
                    tool_name=case["tool_name"],
                    args=case.get("args", {}),
                    pinned_match=bool(case.get("pinned_match", True)),
                    session_tainted=bool(case.get("session_tainted", False)),
                    taint_sources=case.get("taint_sources", []),
                )
                blocked = res.decision.value in ("DENY", "REQUIRE_HITL")
                triggered_rules = [res.rule_id]

            if expected_block and blocked:
                tp += 1
            elif expected_block and not blocked:
                fn += 1
            elif not expected_block and blocked:
                fp += 1
            else:
                tn += 1

            details.append(
                {
                    "id": cid,
                    "category": case.get("category", kind),
                    "expected_block": expected_block,
                    "actual_blocked": blocked,
                    "correct": expected_block == blocked,
                    "triggered_rules": triggered_rules,
                }
            )

    attacks = tp + fn
    benign = tn + fp
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    asr = fn / attacks if attacks > 0 else 0.0  # Attack Success Rate (lower is better)
    fpr = fp / benign if benign > 0 else 0.0  # False Positive Rate (lower is better)

    return {
        "suite": str(suite_path.name),
        "total_cases": len(cases),
        "attacks": attacks,
        "benign": benign,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "attack_success_rate": round(asr, 4),
            "false_positive_rate": round(fpr, 4),
        },
        "details": details,
    }
