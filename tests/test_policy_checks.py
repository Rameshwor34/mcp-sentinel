import json
import socket
import subprocess
from pathlib import Path

import pytest

from sentinel_core.policy import PolicyEngine, ReloadingPolicy, policy_from_mapping
from sentinel_core.policy_checks import check_policy


def case(name="read", tool="lookup", expect="ALLOW", **extra):
    return dict(id=name, server_id="docs", tool_name=tool, expect=expect, **extra)


def test_policy_fixtures(monkeypatch):
    engine = policy_from_mapping(
        {
            "tool_controls": {
                "docs": {
                    "lookup": {"access": "read_only", "manifest_sha256": "a" * 64},
                    "record": {"access": "mutating"},
                }
            }
        }
    )
    cases = [
        case(
            observed_hash="a" * 64,
            arguments={"query": "private input"},
            rule_id="policy_allow",
        ),
        case(
            "drift",
            expect="DENY",
            pinned_match=False,
            rule_id="manifest_drift_detected",
        ),
        case(
            "review",
            "record",
            "REQUIRE_HITL",
            session_tainted=True,
            rule_id="tainted_sink_hitl",
        ),
        case("unknown", expect="DENY", rule_id="tool_manifest_required"),
        case("sensitive", "read_file", "DENY", arguments={"path": "secret/.env"}),
    ]

    def forbidden(*args, **kwargs):
        pytest.fail("Fixture checks must stay offline")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", forbidden)
        patch.setattr(socket, "socket", forbidden)
        patch.setattr(subprocess, "Popen", forbidden)
        report = check_policy(engine, cases)
        assert report == check_policy(engine, cases)
    assert report["ok"] and report["lint"] == []
    assert [row["id"] for row in report["results"]] == [item["id"] for item in cases]
    assert report["results"][-1] == {
        "id": "sensitive",
        "actual": "DENY",
        "expected": "DENY",
        "ok": True,
        "rule_id": "sensitive_path_access",
        "expected_rule_id": None,
    }
    raw = json.dumps(report, allow_nan=False)
    for hidden in ("arguments", "reasons", "private input", "secret", ".env", "a" * 64):
        assert hidden not in raw


def test_policy_mismatches():
    report = check_policy(
        PolicyEngine(),
        [
            case("wrong decision", expect="DENY"),
            case("wrong rule", rule_id="not_the_rule"),
            case("correct"),
        ],
    )
    assert not report["ok"] and not report["lint"]
    wrong, rule, correct = report["results"]
    assert (
        wrong["actual"] == "ALLOW" and wrong["expected"] == "DENY" and not wrong["ok"]
    )
    assert (
        rule["rule_id"] == "policy_allow"
        and rule["expected_rule_id"] == "not_the_rule"
        and not rule["ok"]
    )
    assert correct["ok"]


def test_policy_lint():
    engine = policy_from_mapping(
        {
            "default_allow_tools": False,
            "allowed_tools": ["docs::blocked", "clash", "amount"],
            "denied_tools": ["blocked", "clash"],
            "tool_controls": {
                "docs": {
                    "blocked": {"access": "read_only"},
                    "unlisted": {"access": "mutating"},
                    "amount": {
                        "access": "mutating",
                        "arguments": {
                            "private-key": {
                                "required": True,
                                "min": 1,
                                "max": 5,
                                "enum": [True, "private-value", 8],
                            },
                        },
                    },
                }
            },
        }
    )
    report = check_policy(engine)
    assert not report["ok"] and report["results"] == []
    assert [(i["tool"], i["code"]) for i in report["lint"]] == [
        ("clash", "shadowed_allow"),
        ("docs::blocked", "shadowed_allow"),
        ("docs::amount", "impossible_argument"),
        ("docs::blocked", "denied_control"),
        ("docs::unlisted", "unlisted_control"),
    ]
    assert "private-" not in json.dumps(report)


def test_freeze_is_intentional():
    engine = policy_from_mapping(
        {
            "default_allow_tools": False,
            "allowed_tools": ["lookup", "docs::record"],
            "denied_tools": ["other::lookup"],
            "emergency_read_only": True,
            "tool_controls": {
                "docs": {
                    "lookup": {"access": "read_only", "manifest_sha256": "f" * 64},
                    "record": {
                        "access": "mutating",
                        "arguments": {
                            "size": {
                                "required": True,
                                "min": 1,
                                "max": 5,
                                "enum": [0, 5],
                            },
                            "optional": {"min": 1, "enum": [0]},
                        },
                    },
                }
            },
        }
    )
    report = check_policy(
        engine,
        [
            case(observed_hash="f" * 64),
            case("blocked write", "record", "DENY", rule_id="emergency_read_only"),
        ],
    )
    assert report["ok"] and report["lint"] == []
    assert check_policy(policy_from_mapping({"emergency_read_only": True}))["ok"]


def test_policy_coverage():
    engine = policy_from_mapping(
        {
            "default_allow_tools": False,
            "allowed_tools": ["lookup", "docs::lookup", "docs::save"],
            "denied_tools": ["delete", "billing::cancel"],
            "tool_controls": {"docs": {"save": {"access": "mutating"}}},
        }
    )
    checks = [
        case(),
        case("also lookup"),
        case("unknown", "other", "DENY"),
        case("deletion", "delete", "DENY"),
    ]
    report = check_policy(engine, checks)
    assert report["ok"]
    assert report["coverage"] == {
        "configured": 5,
        "covered": 3,
        "percent": 60,
        "missing": ["billing::cancel", "docs::save"],
    }
    assert check_policy(engine)["coverage"]["covered"] == 0
    assert check_policy(PolicyEngine())["coverage"] == {
        "configured": 0,
        "covered": 0,
        "missing": [],
        "percent": None,
    }


@pytest.mark.parametrize(
    "cases",
    [
        [],
        {},
        [None],
        [{}],
        [case(), case()],
        [case(extra=True)],
        [case(name=" ")],
        [case(tool="docs::lookup")],
        [case(name=51)],
        [case(expect="allow")],
        [case(expect={})],
        [case(rule_id=None)],
        [case(session_tainted=1)],
        [case(pinned_match="true")],
        [case(observed_hash=None)],
        [case(observed_hash="A" * 64)],
        [case(observed_hash="a" * 63)],
        [case(arguments=[])],
        [case(arguments={1: "key"})],
        [case(arguments={"a": (1, 2)})],
        [case(arguments={"nested": [{"x": float("nan")}]})],
        [case(arguments={"x": float("inf")})],
        [case(arguments={"x": "\ud800"})],
    ],
)
def test_invalid_cases(cases):
    with pytest.raises(ValueError):
        check_policy(PolicyEngine(), cases)


def test_no_live_reload_or_partial_evaluation(monkeypatch):
    engine = PolicyEngine()
    cases = [case(str(i)) for i in range(500)]
    assert len(check_policy(engine, cases)["results"]) == 500
    with pytest.raises(ValueError):
        check_policy(engine, cases + [case("overflow")])
    with pytest.raises(ValueError):
        check_policy(ReloadingPolicy(Path("unused"), loader=lambda _: engine), [case()])
    monkeypatch.setattr(
        engine, "evaluate_tool_call", lambda *a, **kw: pytest.fail("Early evaluation")
    )
    with pytest.raises(ValueError):
        check_policy(engine, [case(), case("bad", arguments=[1])])
