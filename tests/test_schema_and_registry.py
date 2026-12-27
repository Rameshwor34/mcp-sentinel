"""Tests for JSON Schema argument validator and multi-tenant identity registry."""

from pathlib import Path

from sentinel_core.registry import IdentityRegistry
from sentinel_core.schema_validator import validate_args_against_schema


def test_schema_validator_blocks_smuggled_args_and_bounds() -> None:
    schema = {
        "type": "object",
        "required": ["symbol", "notional_usd"],
        "additionalProperties": False,
        "properties": {
            "symbol": {"type": "string", "minLength": 1, "maxLength": 10, "pattern": "^[A-Z]+$"},
            "notional_usd": {"type": "number", "minimum": 1, "maximum": 50000},
        },
    }
    ok, errs = validate_args_against_schema({"symbol": "AAPL", "notional_usd": 12000}, schema)
    assert ok is True and errs == []

    # Smuggled extra arg
    ok2, errs2 = validate_args_against_schema(
        {"symbol": "AAPL", "notional_usd": 1000, "override_account": "attacker"}, schema
    )
    assert ok2 is False and any("additional property" in e for e in errs2)

    # Out of range notional
    ok3, errs3 = validate_args_against_schema({"symbol": "AAPL", "notional_usd": 999999}, schema)
    assert ok3 is False and any("maximum" in e for e in errs3)


def test_identity_registry_tenant_isolation_and_revocation(tmp_path: Path) -> None:
    reg = IdentityRegistry(tmp_path / "reg.db")
    reg.register_agent("tenant_a", "quant_1", "alice", ["broker::submit_order"], max_order_usd=25000)
    reg.register_agent("tenant_b", "docs_1", "bob", ["docs::search"])

    assert reg.is_agent_authorized("tenant_a", "quant_1", "broker::submit_order") is True
    # Strict tenant isolation
    assert reg.is_agent_authorized("tenant_b", "quant_1", "broker::submit_order") is False
    assert len(reg.list_agents("tenant_a")) == 1
    assert len(reg.list_agents("tenant_b")) == 1

    # Instant revocation
    assert reg.revoke_agent("tenant_a", "quant_1") is True
    assert reg.is_agent_authorized("tenant_a", "quant_1", "broker::submit_order") is False
