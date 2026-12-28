# Security Policy (`SECURITY.md`)

## Supported Versions & LTS Policy

| Version | Support Window | Security Fixes |
| :--- | :--- | :--- |
| `0.1.x` | Active | Yes |

## Reporting a Vulnerability (VDP)

Please report security vulnerabilities privately via GitHub Security Advisories on this repository rather than opening a public issue. Include reproduction steps, affected module/commit, and impact assessment.

## Remediation SLA Targets

| Severity | Target Triage | Target Patch Window |
| :--- | :--- | :--- |
| **CRITICAL** (CVSS 9.0–10.0) | ≤ 4 hours | ≤ 48 hours |
| **HIGH** (CVSS 7.0–8.9) | ≤ 24 hours | ≤ 7 days |
| **MEDIUM** (CVSS 4.0–6.9) | ≤ 72 hours | ≤ 30 days |
| **LOW** (CVSS 0.1–3.9) | ≤ 5 business days | ≤ 90 days |

## Security Architecture Commitments

- Zero mandatory runtime dependencies in core engine.
- Fail-closed default-deny enforcement for mutating/sensitive tool calls.
- Tamper-evident SHA-256 hash-chained audit ledger (`sentinel audit verify`).
- Zero phone-home telemetry in air-gapped deployments.
