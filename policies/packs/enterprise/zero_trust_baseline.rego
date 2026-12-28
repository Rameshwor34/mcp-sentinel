package mcp.sentinel.packs.enterprise_baseline

# Corporate zero-trust baseline (tighten-only by business units)
deny[reason] if {
    not input.manifest_pin_valid
    reason := "zero_trust: tool manifest SHA-256 pin mismatch (possible rug pull)"
}

deny[reason] if {
    input.delegation_hops > 3
    reason := "zero_trust: agent-to-agent delegation depth exceeded"
}

require_hitl[reason] if {
    input.environment == "prod"
    input.tool_mutability == "mutating"
    reason := "zero_trust: mutating production tool calls require HITL approval"
}
