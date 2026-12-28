# SIG / CAIQ Vendor Security Questionnaire Baseline

> Pre-filled technical answers mapped to real code in `mcp-sentinel` to accelerate Fortune 500 Third-Party Risk Management (TPRM) reviews.

| # | Question | Answer | Evidence |
| :--- | :--- | :--- | :--- |
| 1 | Does the platform support SSO (SAML 2.0 / OIDC) and SCIM 2.0? | Yes (adapters & live HTTP clients included). | `enterprise_auth.py`, `enterprise_connectors.py` |
| 2 | Is role-based & attribute-based access control enforced? | Yes, with SoD conflict checks and dual-control approvals. | `enterprise_authz.py` |
| 3 | Is data encrypted at rest and in transit? | Yes — TLS 1.3 builder, envelope encryption, KMS CMK Terraform module. | `enterprise_crypto.py`, `deploy/terraform/main.tf` |
| 4 | Are audit logs tamper-evident and immutable? | Yes — SHA-256 hash chain + Merkle checkpoints + S3 Object Lock WORM. | `audit.py`, `enterprise_audit_compliance.py`, `S3ObjectLockSink` |
| 5 | Does the product send phone-home telemetry? | No — air-gap mode explicitly sets `phoneHome: false`. | `deploy/helm/mcp-sentinel/values-airgap.yaml` |
| 6 | Are containers run non-root with read-only rootfs? | Yes — UID `10001`, `readOnlyRootFilesystem: true`, `cap_drop: ALL`. | `Dockerfile`, `deploy/helm/mcp-sentinel/values.yaml` |
| 7 | Is an SBOM provided? | Yes — CycloneDX 1.5 generated in CI on every push/PR. | `.github/workflows/security.yml`, `sentinel sbom` |
| 8 | What are your vulnerability patching SLAs? | Critical ≤ 48h, High ≤ 7d, Medium ≤ 30d, Low ≤ 90d. | `SECURITY.md` |
