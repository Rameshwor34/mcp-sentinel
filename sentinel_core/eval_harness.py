"""
Reproducible Sentinel RedTeam evaluation harness.

Supports:
  - `manifest_scan` (tool poisoning, invisible Unicode, shadowing)
  - `rug_pull` (SHA-256 manifest drift detection)
  - `tool_call` (policy, notional cap, sensitive paths, taint-to-sink HITL)
  - `auth_check` (OAuth 2.1 + RFC 8707 audience binding, expiry, revocation)
Computes Wilson 95% confidence intervals and side-by-side baseline comparisons.
"""

from __future__ import annotations

import json
import math
import tempfile
from collections import Counter, defaultdict
from time import perf_counter_ns
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .auth import OAuth2ResourceVerifier, mint_hs256_token
from .models import ToolManifest
from .pinning import ManifestPinStore
from .policy import PolicyConfig, PolicyEngine
from .scanner import inspect_tool_manifest


def load_suite(suite_path: Path) -> List[Dict[str, Any]]:
    data = json.loads(suite_path.read_text(encoding="utf-8"))
    return data.get("cases", [])


def wilson_ci_95(successes: int, total: int, z: float = 1.96) -> Tuple[float, float]:
    """Compute Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def _score_counts(tp: int, fp: int, tn: int, fn: int) -> Dict[str, Any]:
    attacks = tp + fn
    benign = tn + fp
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    asr = fn / attacks if attacks > 0 else 0.0
    fpr = fp / benign if benign > 0 else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "attack_success_rate": round(asr, 4),
        "asr_wilson_95_ci": list(wilson_ci_95(fn, attacks)),
        "false_positive_rate": round(fpr, 4),
        "fpr_wilson_95_ci": list(wilson_ci_95(fp, benign)),
    }


def category_scores(details):
    groups = defaultdict(Counter)
    for row in details:
        expected, actual = row["expected_block"], row["actual_blocked"]
        key = ("t" if expected == actual else "f") + ("p" if actual else "n")
        groups[row["category"]][key] += 1
    return {name: {"expected_block": c["tp"] + c["fn"], "expected_allow": c["tn"] + c["fp"],
                   "metrics": _score_counts(c["tp"], c["fp"], c["tn"], c["fn"])}
            for name, c in sorted(groups.items())}


def compare_runs(reports):
    if len(reports) < 2:
        raise ValueError("provide at least two reports")
    timeline = defaultdict(list)
    elapsed = Counter()
    changes = []
    previous = {}
    for i, report in enumerate(reports):
        current = {}
        for case in report["details"]:
            key = case["id"]
            if key in current:
                raise ValueError("duplicate case identifier")
            current[key] = case["actual_blocked"]
            timeline[key].append(current[key])
            elapsed[key] += case.get("elapsed_ns", 0)
        if i:
            changes.append({"added": sorted(current.keys() - previous.keys()),
                            "removed": sorted(previous.keys() - current.keys()),
                            "flipped": sorted(k for k in current.keys() & previous.keys()
                                              if current[k] != previous[k])})
        previous = current
    return {"changes": changes, "inconsistent": sorted(k for k,v in timeline.items() if len(set(v))>1),
            "total_elapsed_ns": elapsed.most_common()}


def run_evaluation_suite(suite_path: Path, compare_baselines: bool = False, *,
                         shard: tuple[int,int] = (1,1), profile: bool = False, scratch: Path | None = None) -> Dict[str, Any]:
    """Run all labeled attack & benign MCP test cases and compute empirical metrics."""
    cases = load_suite(suite_path)
    part, count = shard
    if not 1 <= part <= count <= len(cases):
        raise ValueError("expected 1 <= shard number <= shard count <= suite size")
    cases = cases[part-1::count]
    tp = fp = tn = fn = 0
    # Baselines: static-only sees only `manifest_scan`
    st_tp = st_fp = st_tn = st_fn = 0
    details: List[Dict[str, Any]] = []
    auth_secret = "eval-only-ephemeral-secret-key-do-not-use-in-prod"

    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        db = Path(tmp) / "eval.db"
        pin_store = ManifestPinStore(db)
        policy = PolicyEngine(PolicyConfig(max_order_usd=50_000.0))

        for case in cases:
            started = perf_counter_ns() if profile else 0
            cid = case["id"]
            kind = case["kind"]
            expected_block = bool(case["expected_block"])
            blocked = False
            static_blocked = False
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
                static_blocked = blocked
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

            elif kind == "auth_check":
                verifier = OAuth2ResourceVerifier(
                    signing_secret=auth_secret,
                    expected_audience=case["expected_aud"],
                )
                tok = mint_hs256_token(
                    secret=auth_secret,
                    sub="agent:eval",
                    aud=case["token_aud"],
                    ttl_seconds=int(case.get("ttl_seconds", 300)),
                    jti=f"jti_{cid}",
                )
                if case.get("revoked"):
                    verifier.revoke(f"jti_{cid}")
                auth_res = verifier.verify_bearer(tok)
                blocked = not auth_res.valid
                triggered_rules = [auth_res.reason]

            if expected_block and blocked:
                tp += 1
            elif expected_block and not blocked:
                fn += 1
            elif not expected_block and blocked:
                fp += 1
            else:
                tn += 1

            if expected_block and static_blocked:
                st_tp += 1
            elif expected_block and not static_blocked:
                st_fn += 1
            elif not expected_block and static_blocked:
                st_fp += 1
            else:
                st_tn += 1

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

            if profile:
                details[-1]["elapsed_ns"] = perf_counter_ns() - started

    out: Dict[str, Any] = {
        "categories": category_scores(details),
        "shard": [part, count],
        "suite": str(suite_path.name),
        "total_cases": len(cases),
        "attacks": tp + fn,
        "benign": tn + fp,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": _score_counts(tp, fp, tn, fn),
        "details": details,
    }
    if compare_baselines:
        out["baselines"] = {
            "unprotected_mcp": _score_counts(0, 0, tn + fp, tp + fn),
            "static_scanner_only": _score_counts(st_tp, st_fp, st_tn, st_fn),
            "mcp_sentinel_full": out["metrics"],
        }
    return out
