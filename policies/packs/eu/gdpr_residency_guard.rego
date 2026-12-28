package mcp.sentinel.packs.gdpr

# Enforce EU data residency boundaries
deny[reason] if {
    input.data_region == "EU"
    not input.target_server_region in {"EU", "EEA"}
    reason := "GDPR Chapter V: EU personal data transfer outside EEA blocked"
}
