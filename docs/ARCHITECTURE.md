# MCP Sentinel — Architecture Guide

See [MCP_Sentinel_Enterprise_Blueprint_10_Page.pdf](MCP_Sentinel_Enterprise_Blueprint_10_Page.pdf) for the complete visual blueprint.

## Data Plane vs. Control Plane

1. **Data Plane (Hot Path — `sentinel_core/gateway.py`):**
   - Intercepts JSON-RPC traffic over `stdio` between an AI host (Claude Desktop, Claude Code, Cursor, VS Code) and any upstream MCP server.
   - Executes deterministic checks in order:
     1. Manifest SHA-256 hash pinning (`tools/list`) to block `listChanged` rug pulls.
     2. Static tool-poisoning & invisible Unicode smuggling detection.
     3. Deterministic policy evaluation (`policy.py` mirroring `policies/` OPA/Rego rules).
     4. Inline DLP secret/PII redaction (`dlp.py`).
     5. Session taint propagation (untrusted responses taint subsequent privileged sinks).
     6. Tamper-evident append to the SHA-256 hash-chained SQLite audit ledger (`audit.py`).

2. **Control Plane & Intelligence (`sentinel_core/` + `web/`):**
   - **Sentinel Scan (`scanner.py`)** discovers local Claude/Cursor/VS Code MCP configs and inspects them pre-execution.
   - **Sentinel Graph (`graph.py`)** models multi-hop attack paths and runs RBCO robust cut optimization to minimize worst-case blast radius within a utility budget.
   - **Sentinel RedTeam (`eval_harness.py`)** runs reproducible local adversarial suites measuring ASR, FPR, Precision, Recall, and F1.
   - **Command Center (`server.py` + `web/index.html`)** serves real telemetry with zero fabricated metrics.
