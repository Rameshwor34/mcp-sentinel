package mcp.sentinel.packs.hipaa

default allow := false

# Block any external HTTP send carrying unredacted PHI tags
deny[reason] if {
    input.data_tags[_] == "PHI"
    not input.dlp_redacted
    input.destination_class == "external"
    reason := "HIPAA 164.312(e): unredacted PHI egress blocked"
}

require_hitl[reason] if {
    input.data_tags[_] == "PHI"
    input.tool_mutability == "mutating"
    reason := "HIPAA: mutating operation involving PHI requires human approval"
}
