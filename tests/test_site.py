"""Check public examples against Sentinel's real policy implementation."""

from itertools import product
import json
from pathlib import Path
import shutil
import subprocess
import pytest

from sentinel_core.policy import PolicyEngine

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(
    not shutil.which("node"), reason="requires Node for the browser demo"
)
def test_policy_playground():
    engine = PolicyEngine()
    cases = list(product(range(0, 100001, 1000), [False, True], [False, True]))
    js = """const {evaluateOrder}=require('./site/app.js');
    const rows=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
    console.log(JSON.stringify(rows.map(args=>evaluateOrder(...args).slice(0,2))));"""
    actual = json.loads(
        subprocess.check_output(
            ["node", "-e", js], input=json.dumps(cases), text=True, cwd=ROOT
        )
    )
    titles = {"ALLOW": "Allowed", "DENY": "Denied", "REQUIRE_HITL": "Review required"}
    for (amount, tainted, changed), observed in zip(cases, actual, strict=True):
        result = engine.evaluate_tool_call(
            "broker",
            "submit_order",
            {"notional_usd": amount},
            pinned_match=not changed,
            session_tainted=tainted,
        )
        assert observed == [result.rule_id, titles[result.decision.value]]


def test_reference_graph():
    from tools.site_model import render

    assert (ROOT / "site" / "example.js").read_text(encoding="utf8") == render()


def test_pin_review():
    from tools.site_model import manifest_examples
    from sentinel_core.pinning import compute_manifest_hash

    rows = manifest_examples()
    assert len({row["hash"] for row in rows}) == 4
    assert [row["decision"] for row in rows] == ["ALLOW", "DENY", "DENY", "DENY"]
    for row in rows:
        assert row["hash"] == compute_manifest_hash(
            "docs", "read_document", row["description"], row["schema"]
        )
