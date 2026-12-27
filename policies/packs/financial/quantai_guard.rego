package mcp.sentinel.financial.quantai

# QuantAI Financial Guardrail Pack (OPA / Rego)
# Deterministic controls governing autonomous financial research & order-execution agents.

import data.mcp.sentinel.base

default allow := false

# Hard deterministic notional cap — LLM classifiers can never override this limit
deny contains "exceeds_notional_cap" if {
    input.tool.name == "submit_order"
    input.args.notional_usd > input.agent.max_order_usd
}

# Tainted external news/email context reaching order execution requires human sign-off
require_hitl contains "tainted_order_exec" if {
    input.tool.risk_class == "irreversible_financial"
    input.session.tainted == true
}

allow if {
    count(deny) == 0
    count(require_hitl) == 0
    count(base.deny) == 0
    count(base.require_hitl) == 0
    input.tool.fq_name in input.agent.allowed_tools
}
