import json
import pytest
from sentinel_core.gateway import SentinelGatewayProcessor
from sentinel_core.models import Decision
from sentinel_core.pinning import compute_manifest_hash
from sentinel_core.policy import ReloadingPolicy, policy_from_mapping

TOOL = {
    "name": "lookup",
    "description": "Return a matching record",
    "inputSchema": {"type": "object"},
}
DIGEST = compute_manifest_hash(
    "docs", "lookup", TOOL["description"], TOOL["inputSchema"]
)
READ = {"access": "read_only", "manifest_sha256": DIGEST}
RULE = {
    "access": "mutating",
    "reject_extra": True,
    "arguments": {
        "amount": {"required": True, "min": 1, "max": 25},
        "ledger": {"required": True, "enum": ["sandbox"]},
        "confirm": {"enum": [True]},
    },
}


def profile(**extra):
    return dict(
        default_allow_tools=True,
        tool_controls={"docs": {"lookup": READ, "record": RULE}},
        **extra,
    )


def test_parameter_constraints():
    data = profile()
    engine = policy_from_mapping(data)

    def check(**args):
        return engine.evaluate_tool_call("docs", "record", args)

    for amount in (1, 25, 4.2):
        assert check(amount=amount, ledger="sandbox").decision == Decision.ALLOW
    for amount in (
        0,
        -1,
        25.01,
        False,
        True,
        None,
        [],
        {},
        float("nan"),
        float("inf"),
        "12",
    ):
        assert (
            check(amount=amount, ledger="sandbox").rule_id == "tool_argument_constraint"
        )
    assert check(ledger="sandbox").decision == Decision.DENY
    assert check(amount=1, ledger="private-value").reasons == [
        "param_not_in_enum:ledger"
    ]
    assert check(amount=1, ledger="sandbox", confirm=1).decision == Decision.DENY
    assert (
        check(amount=1, ledger="sandbox", other="secret").rule_id
        == "unexpected_tool_argument"
    )
    assert (
        engine.evaluate_tool_call("different", "record", {}).decision == Decision.ALLOW
    )


def test_classified_mutation():
    engine = policy_from_mapping(profile())
    args = dict(amount=1, ledger="sandbox")
    result = engine.evaluate_tool_call("docs", "record", args, session_tainted=True)
    assert (
        result.risk_class == "reversible_write"
        and result.rule_id == "tainted_sink_hitl"
    )
    engine = policy_from_mapping({"tool_controls": {"docs": {"submit_order": READ}}})
    assert (
        engine.evaluate_tool_call(
            "docs", "submit_order", {"amount": 999999}, observed_hash=DIGEST
        ).rule_id
        == "exceeds_notional_cap"
    )


@pytest.mark.parametrize(
    "spec",
    [
        None,
        {},
        {"access": "write"},
        {**READ, "manifest_sha256": "abc"},
        {**READ, "unknown": True},
        {**RULE, "reject_extra": "yes"},
        {**READ, "arguments": []},
        *[
            {**READ, "arguments": {"key": rule}}
            for rule in [
                {"min": False},
                {"min": 2, "max": 1},
                {"max": float("inf")},
                {"enum": []},
                {"enum": [{}]},
                {"required": "yes"},
                {"pattern": ".*"},
                {},
            ]
        ],
    ],
)
def test_invalid_controls(spec):
    with pytest.raises(ValueError):
        policy_from_mapping({"tool_controls": {"docs": {"lookup": spec}}})


def test_emergency_freeze(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(profile()))
    gateway = SentinelGatewayProcessor("docs", policy=ReloadingPolicy(path))

    def run(name="lookup"):
        req = dict(
            jsonrpc="2.0",
            id=2,
            method="tools/call",
            params=dict(name=name, arguments={}),
        )
        fwd, err = gateway.process_client_message(req)
        if err:
            assert fwd is None
            return err["error"]["data"]["rule_id"]
        assert fwd == req
        return "sent"

    def list_tools(tools, reply=1):
        gateway.process_client_message(dict(jsonrpc="2.0", id=1, method="tools/list"))
        gateway.process_server_message(
            dict(jsonrpc="2.0", id=reply, result={"tools": tools})
        )

    assert run("unknown") == "sent"
    path.write_text(json.dumps(profile(emergency_read_only=True)))
    assert run("unknown") == run("record") == "emergency_read_only"
    assert run() == "tool_manifest_required"
    list_tools([TOOL], reply=9)
    assert run() == "tool_manifest_required"
    list_tools([TOOL, TOOL])
    assert run() == "tool_manifest_required"
    list_tools([TOOL])
    assert run() == "sent"
    path.write_text(
        json.dumps(profile(emergency_read_only=True, denied_tools=["lookup"]))
    )
    assert run() == "explicit_tool_deny"
    path.write_text(json.dumps(profile(emergency_read_only=True)))
    gateway.process_server_message(
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
    )
    assert run() == "tool_manifest_required"
    list_tools([TOOL])
    assert run() == "sent"
    list_tools([dict(TOOL, description="Changed")])
    assert run() == "manifest_drift_detected"
    path.write_text(json.dumps(profile(emergency_read_only="false")))
    assert run("unknown") == "policy_unavailable"
    path.write_text(json.dumps(profile()))
    assert run("unknown") == "sent"
    assert gateway.audit.verify_chain().valid


def test_freeze_without_review():
    engine = policy_from_mapping(
        {
            "emergency_read_only": True,
            "tool_controls": {"docs": {"get": {"access": "read_only"}, "update": READ}},
        }
    )
    for tool in ("get", "update", "other"):
        assert (
            engine.evaluate_tool_call("docs", tool, {}, observed_hash=DIGEST).rule_id
            == "emergency_read_only"
        )


def test_discovery_pages_and_replay(tmp_path, monkeypatch):
    from sentinel_core.replay import replay_events_under_policy
    from sentinel_core.replay_study import calculate, select
    from sentinel_core.enterprise_protocol import validate_jsonrpc_frame

    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    engine = policy_from_mapping(profile(emergency_read_only=True))
    gateway = SentinelGatewayProcessor("docs", policy=engine)

    def request(id, **params):
        gateway.process_client_message(
            dict(jsonrpc="2.0", id=id, method="tools/list", params=params)
        )

    def reply(id, tools, **kw):
        gateway.process_server_message(
            dict(jsonrpc="2.0", id=id, result=dict(tools=tools, **kw))
        )

    def call():
        fwd, _ = gateway.process_client_message(
            dict(jsonrpc="2.0", id=123, method="tools/call", params={"name": "lookup"})
        )
        return fwd is not None

    assert not validate_jsonrpc_frame(b"", {"jsonrpc": "2.0", "method": "tools/list"})[
        0
    ]
    request("old")
    request("current")
    reply("current", [TOOL], nextCursor="second")
    reply("old", [dict(TOOL, description="Earlier description")])
    assert call()
    request(5, cursor="second")
    reply(5, [dict(TOOL, name="other")], nextCursor="third")
    assert call()
    request(6, cursor="third")
    reply(6, [TOOL])
    assert not call()
    request(7)
    reply(7, [TOOL])
    assert call()
    gateway.process_server_message(
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
    )
    assert not call()
    events = gateway.audit.list_events()
    assert [e["manifest_sha256"] for e in events] == ["", DIGEST, "", DIGEST, DIGEST]
    assert replay_events_under_policy(events, engine)["unchanged"] == 5
    selected, _ = select(events, {})
    for observation in selected:
        result = calculate(engine, observation, {})
        assert result["old"] == result["new"]
    assert gateway.audit.verify_chain().valid


def test_site_download_with_gateway(tmp_path, monkeypatch):
    from tools.site_model import freeze_example, manifest_examples
    from sentinel_core.policy import parse_policy

    example = freeze_example()
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    processor = SentinelGatewayProcessor(
        "docs", policy=parse_policy(json.dumps(example["profile"]))
    )
    base = manifest_examples()[0]
    processor.process_client_message({"method": "tools/list", "id": 1})
    processor.process_server_message(
        {
            "result": {
                "tools": [
                    dict(
                        name="read_document",
                        description=base["description"],
                        inputSchema=base["schema"],
                    )
                ]
            },
            "id": 1,
        }
    )
    for i, (tool, path) in enumerate(
        [
            ("read_document", "notes.md"),
            ("read_document", "payroll.csv"),
            ("write_document", "notes.md"),
        ]
    ):
        fwd, err = processor.process_client_message(
            {
                "method": "tools/call",
                "id": i + 2,
                "params": {"name": tool, "arguments": {"path": path}},
            }
        )
        assert bool(fwd) == (i == 0)
        if err:
            assert err["error"]["data"]["rule_id"] == example["samples"][1][i]["rule"]
