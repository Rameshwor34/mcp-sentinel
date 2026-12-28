# SOC 2 Type II / ISO 27001:2022 / ISO 42001 Evidence Matrix

> **Template Notice:** This matrix maps real, implemented technical controls and automated tests inside `mcp-sentinel` to audit clauses. It is **not** a third-party auditor attestation or certification; an independent CPA/ISMS auditor must inspect live production evidence to issue a formal report.

| Control Area | SOC 2 | ISO 27001 | ISO 42001 | Repo Evidence (Code / DDL / Infra) | Automated Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| SSO, MFA & Conditional Access | CC6.1 | A.5.15, A.5.17 | A.6.2 | `sentinel_core/enterprise_auth.py`, `enterprise_connectors.py` (`OidcDiscoveryClient`) | `tests/test_enterprise_pass1.py` |
| RBAC, SoD & JIT Elevation | CC6.2, CC6.3 | A.5.18, A.8.2 | A.8.4 | `sentinel_core/enterprise_authz.py`, `deploy/sql/001_postgresql_schema.sql` (RLS) | `tests/test_enterprise_pass1.py` |
| Encryption & KMS/BYOK | CC6.6, CC6.7 | A.8.24 | A.8.4 | `sentinel_core/enterprise_crypto.py`, `deploy/terraform/main.tf` (KMS + rotation) | `tests/test_enterprise_pass2.py` |
| Immutable Hash-Chained Audit | CC7.2 | A.8.15 | A.9.3 | `sentinel_core/audit.py`, `enterprise_audit_compliance.py`, `deploy/sql/001_postgresql_schema.sql` | `sentinel audit verify`, `tests/test_audit_and_policy.py` |
| WORM Archival (S3 Object Lock) | CC7.2, C1.1 | A.8.13 | A.9.3 | `deploy/terraform/main.tf`, `enterprise_connectors.py` (`S3ObjectLockSink`) | `tests/test_enterprise_connectors_and_infra.py` |
| Change Management & Signing | CC8.1 | A.8.32 | A.6.2 | `sentinel_core/bundle_signing.py`, `policies/packs/`, `.github/workflows/release.yml` | `tests/test_bundle_and_otel.py` |
| AI Guardrails & Prompt Injection | CC7.1 | A.8.28 | A.6.2, A.8.4 | `sentinel_core/enterprise_ai_sandbox.py`, `eval/suites/mcp_attacks_v2.json` | `sentinel eval --fail-under-f1 0.85` |
| Hardened Container / K8s Runtime | CC6.6 | A.8.20 | A.8.4 | `Dockerfile`, `deploy/helm/mcp-sentinel/`, `deploy/k8s/crds/mcpsentinel_crds.yaml` | `evaluate_k8s_admission` tests |
| Vulnerability & Supply Chain | CC7.1 | A.8.8 | A.8.4 | `sentinel_core/supply_chain.py`, `.github/workflows/security.yml`, `SECURITY.md` | `sentinel sbom` |
