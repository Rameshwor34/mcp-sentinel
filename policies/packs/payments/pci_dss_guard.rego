package mcp.sentinel.packs.pci

# Block raw payment card numbers (PAN) entering LLM context or external servers
deny[reason] if {
    input.data_tags[_] == "PAN"
    not input.tokenized
    reason := "PCI-DSS v4.0 Req 3.5: raw PAN must be tokenized before tool execution"
}

deny[reason] if {
    input.server_risk_tier == "UNTRUSTED"
    input.data_tags[_] == "CHD"
    reason := "PCI-DSS: cardholder data disallowed on untrusted MCP server"
}
