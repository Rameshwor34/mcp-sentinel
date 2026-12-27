package mcp.sentinel.compiled.rbco

# Auto-compiled by MCP Sentinel RBCO Policy Compiler at 2026-12-27T13:41:00.123755Z
# Baseline worst-case blast radius : 2.2547
# Residual worst-case blast radius : 0.0  (100.0% reduction)

default allow := false

require_hitl contains "rbco_cut_1" if {
    input.flow.source == "mcp:email_ingest"
    input.flow.target == "agent:quant_alpha"
}

require_hitl contains "rbco_cut_2" if {
    input.flow.source == "mcp:market_news"
    input.flow.target == "agent:quant_alpha"
}

allow if {
    count(require_hitl) == 0
}
