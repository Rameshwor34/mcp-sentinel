# MCP Sentinel — Formal Threat Model

## Trust Boundaries

**Untrusted:** LLM outputs, third-party MCP servers, tool descriptions/schemas, dynamic `listChanged` notifications, retrieved documents/emails/web pages, peer agent outputs.

**Trusted Computing Base (TCB):** Signed Sentinel Gateway binary/code, version-controlled policy bundle, SHA-256 tool manifest pin store, append-only hash-chained audit ledger.

## Covered Threat Vectors

| ID | Threat | Primary Control |
| :--- | :--- | :--- |
| T1 | Tool Poisoning | Static/semantic inspection + Unicode smuggling filter |
| T2 | Rug-Pull Update (`listChanged`) | Cryptographic SHA-256 manifest hash pinning |
| T3 | Tool Shadowing / Collision | Cross-server collision detector + `server_id::tool` namespacing |
| T4 | Indirect Prompt Injection | Taint tracking into privileged sinks → HITL gate |
| T5 | Credential / Secret Exposure | Config env scanner + inline DLP redaction + sensitive path blocks |
| T6 | Cross-Server Privilege Escalation | Sentinel Graph attack-path analysis + RBCO minimal policy cuts |
| T7 | Unauthorized Financial Execution | Deterministic notional caps (`quantai_guard.rego`) |
| T8 | Audit Log Tampering | SHA-256 hash chain (`prev_hash` → `event_hash`) + `audit verify` |
