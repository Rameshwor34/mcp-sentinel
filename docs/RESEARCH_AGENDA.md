# MCP Sentinel — Q1 / A* Research Agenda

This document separates peer-reviewed research contributions from commercial product engineering.

## Flagship Research Tracks

### R1. Distributionally Robust Security Intervention on Temporal Agent Graphs (RBCO)
- **Formulation:** Given a temporal MCP attack graph $G_t$ and an uncertainty set $\mathcal{U}(G_t)$ over edge exploit probabilities:
  $$\min_{x \in \mathcal{X}} \max_{P \in \mathcal{U}(G_t)} \mathbb{E}_P[\text{BlastRadius}(x, G_t)] + \lambda \cdot \text{UtilityLoss}(x) \quad \text{s.t. } \text{Latency}(x) \le B$$
- **Prototype:** `sentinel_core/graph.py` (`SentinelGraph.optimize_rbco_intervention`)
- **Target Venues:** IEEE S&P, ACM CCS, IEEE TDSC

### R2. Information-Flow & Taint Tracking Across LLM-Mediated Tool Chains
- Formalizes explicit + implicit taint propagation from untrusted MCP responses to privileged tool sinks.
- **Target Venues:** USENIX Security, NDSS, ACM CCS

### R3. Behavioral Fingerprinting for Silent Rug-Pull Detection
- Detects compromised MCP backends whose `tools/list` SHA-256 manifests remain byte-identical using online Welford z-scores over argument entropy, payload size, and error rates.
- **Prototype:** `sentinel_core/behavioral.py`
- **Target Venues:** IEEE TIFS, Computers & Security

### R4. Formal Capability-Based Delegated Authorization
- Verifies non-escalation invariants over OAuth 2.1 + RFC 8707 delegated multi-hop agent tokens.
- **Target Venues:** IEEE CSF, ACM CCS

### R5. Adaptive Cross-Model MCP Red-Teaming
- Studies how instruction-following alignment affects susceptibility to metadata poisoning across model families.
- **Prototype:** `sentinel_core/eval_harness.py` + `eval/suites/mcp_attacks_v2.json`
- **Target Venues:** USENIX Security, NeurIPS Datasets & Benchmarks

## Threats to Validity
1. Synthetic suites (`mcp_attacks_v2.json`) are regression baselines and must be supplemented with adaptive black-box/white-box attackers before making publication claims.
2. Welford behavioral baselines assume approximate stationarity during warm-up and require periodic re-baselining after legitimate product updates.
