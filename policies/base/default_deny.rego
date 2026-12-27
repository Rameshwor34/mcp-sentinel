package mcp.sentinel.base

# MCP Sentinel — Default-Deny Base Policy (OPA / Rego)
# Enforces anti-rug-pull manifest hash pinning, namespace isolation, and sensitive-path blocking.

default allow := false

# 1. Anti-rug-pull: block immediately if tool manifest SHA-256 drifted from approved pin
deny contains "manifest_drift_detected" if {
    input.tool.current_sha256 != input.tool.pinned_sha256
}

# 2. Block explicit denylist entries
deny contains "explicit_tool_deny" if {
    input.tool.fq_name in input.policy.denied_tools
}

# 3. Block direct access to sensitive credential paths
deny contains "sensitive_path_access" if {
    regex.match(`(?i)(\.ssh|id_rsa|/etc/passwd|aws/credentials|\.env\b|wallet\.dat)`, sprintf("%v", [input.args]))
}

# 4. Require Human-in-the-Loop (HITL) when untrusted taint flows into a privileged sink
require_hitl contains "tainted_sink_hitl" if {
    input.session.tainted == true
    input.tool.risk_class in {"reversible_write", "irreversible_external", "irreversible_financial"}
}

allow if {
    count(deny) == 0
    count(require_hitl) == 0
    input.tool.fq_name in input.agent.allowed_tools
}
