# MCP Sentinel — Governance Evidence Report

**Generated:** `2026-12-27T13:20:23.551610Z`

> **Disclaimer:** Control mappings reflect technical readiness implemented in MCP Sentinel. Formal regulatory certification (SOC 2, ISO 27001, EU AI Act) requires independent third-party audit.

## 1. Operational Integrity
- **Audit Hash Chain Intact:** `True` (0 events)
- **Pinned Tool Manifests:** `0` (drifts detected: `0`)
- **Pending HITL Approvals:** `0`
- **Local Configs Scanned:** `2` (findings: `0`)

## 2. Reproducible RedTeam Benchmark
- **Suite:** `mcp_attacks_v2.json` (36 cases)
- **Precision / Recall / F1:** `1.0000` / `1.0000` / `1.0000`
- **Attack Success Rate (ASR):** `0.0000`  |  **False Positive Rate (FPR):** `0.0000`

## 3. Framework Control Mappings (Readiness)
| Framework | Control | Title | Sentinel Control | Status |
| :--- | :--- | :--- | :--- | :--- |
| OWASP LLM Top 10 | `LLM01` | Prompt Injection | Sentinel Scan poison/Unicode rules + taint-to-sink HITL escalation | `IMPLEMENTED_CORE` |
| OWASP LLM Top 10 | `LLM02` | Sensitive Information Disclosure | Inline DLP secret/PII redaction + config env secret scanner | `IMPLEMENTED_CORE` |
| OWASP LLM Top 10 | `LLM06` | Excessive Agency | Default-deny policy engine, QuantAI notional caps & RBCO minimal cuts | `IMPLEMENTED_CORE` |
| NIST AI RMF 1.0 | `GOVERN-1.2` | AI Risk Management Policies & Accountability | Version-controlled OPA/Rego packs (`policies/`) + HITL approval queue | `READINESS_MAPPED` |
| NIST AI RMF 1.0 | `MEASURE-2.7` | AI Security & Resilience Evaluation | Reproducible RedTeam suite (`eval/`) with ASR, FPR, F1 & Wilson 95% CI | `IMPLEMENTED_CORE` |
| SOC 2 (CC6.1 / CC7.2) | `CC6.1` | Logical Access Security | OAuth 2.1 + mandatory RFC 8707 audience binding + revocation | `READINESS_MAPPED` |
| SOC 2 (CC6.1 / CC7.2) | `CC7.2` | Anomaly & Change Monitoring | SHA-256 manifest hash pinning + behavioral drift fingerprinting | `IMPLEMENTED_CORE` |
| ISO/IEC 27001:2022 | `A.8.15` | Tamper-Evident Logging | SHA-256 hash-chained SQLite audit ledger (`sentinel audit verify`) | `IMPLEMENTED_CORE` |
| EU AI Act (High-Risk) | `Art. 14` | Human Oversight | HITL gating for irreversible financial/external actions + kill switch | `READINESS_MAPPED` |
