# MCP Sentinel — 500-Item Enterprise Roadmap (10 Passes × 50 Items)

This document tracks the phased implementation of the 500 enterprise additions inside `mcp-sentinel` while keeping the core Python 3.12+ library zero-dependency.

## Progress Summary

| Pass | Scope (Items) | Status | Modules |
| :--- | :--- | :--- | :--- |
| **Pass 1** | Identity, Auth, SSO & Authorization / Access Governance (1–50) | ✅ Implemented & Tested | `sentinel_core/enterprise_auth.py`, `sentinel_core/enterprise_authz.py`, `tests/test_enterprise_pass1.py` |
| **Pass 2** | Secrets, Cryptography & Protocol Completeness (51–100) | ✅ Implemented & Tested | `sentinel_core/enterprise_crypto.py`, `sentinel_core/enterprise_protocol.py`, `tests/test_enterprise_pass2.py` |
| **Pass 3** | HA, Scale, Performance & Storage/DR (101–150) | ✅ Implemented & Tested | `sentinel_core/enterprise_scale_storage.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 4** | Policy-as-Code, GitOps & DLP/Privacy (151–200) | ✅ Implemented & Tested | `sentinel_core/enterprise_policy_dlp.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 5** | Prompt Injection, AI Security & Sandboxing (201–250) | ✅ Implemented & Tested | `sentinel_core/enterprise_ai_sandbox.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 6** | Supply Chain Integrity, Threat Intel & Deception (251–300) | ✅ Implemented & Tested | `sentinel_core/enterprise_supply_threat.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 7** | Audit Immutability & Compliance Frameworks (301–350) | ✅ Implemented & Tested | `sentinel_core/enterprise_audit_compliance.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 8** | Observability, SIEM/SOAR & HITL Workflows (351–400) | ✅ Implemented & Tested | `sentinel_core/enterprise_siem_hitl.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 9** | Fleet Discovery, Multi-Tenancy & Cloud Deployment (401–450) | ✅ Implemented & Tested | `sentinel_core/enterprise_fleet_cloud.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 10** | Command Center UI/UX, Accessibility & Commercial Assurance (451–500) | ✅ Implemented & Tested | `sentinel_core/enterprise_ui_commercial.py`, `tests/test_enterprise_passes_3_to_10.py` |

## Engineering Integration Milestones (Post-Pass 10)
- [x] Real HTTP/wire integration clients (`sentinel_core/enterprise_connectors.py`) — Vault, OIDC/JWKS, SCIM 2.0, Splunk HEC, Datadog, PagerDuty, Slack, Teams, ServiceNow, Jira, ClickHouse, S3 Object Lock WORM, signed webhooks with retry & DLQ.
- [x] Runtime AI guardrails wired directly into `SentinelGatewayProcessor` (`sentinel_core/gateway.py`) — Canary trap, runaway loop/spend breaker, prompt injection/SQLi/shell/XXE/LDAP/Unicode/base64 inspection on requests and tool responses, error sanitization.
- [x] Hardened HTTP gateway (`http_gateway.py`) & Control Plane (`server.py`) — CSP/HSTS/X-Frame-Options headers, `/healthz`, `/readyz`, `/openapi.json`, `/api/enterprise/status`, `/api/compliance/crosswalk`, `/api/ciso/kpi`, `/api/support-bundle`, `413` frame guard, HMAC decision receipts.
- [x] 6 new CLI commands (`support-bundle`, `compliance`, `lockfile`, `wrap`, `ai-scan`, `enterprise-check`).
- [x] Real Postgres (`psycopg` RLS) & zero-dep Redis RESP2 clients (`sentinel_core/enterprise_backends.py`).
- [x] Production SQL/Cypher DDL, Terraform module, K8s CRDs, Helm HA/airgap templates, Enterprise Compose stack (validated via `docker compose config`), Grafana/Prometheus configs, 4 Rego packs, Security/Release CI workflows, `SECURITY.md`, OpenAPI 3.1 spec, Python/TypeScript SDKs, and 6 `docs/enterprise/` kits.

## Pass 1 Checklist (Items 1–50)

### Identity, Authentication & SSO (`sentinel_core/enterprise_auth.py`)
- [x] 1. SAML 2.0 SSO (`SamlServiceProvider`)
- [x] 2. OIDC SSO with PKCE (`generate_pkce_pair`, `verify_pkce`, `build_oidc_auth_url`)
- [x] 3. SCIM 2.0 User Provisioning (`ScimDirectory`, `ScimUser`)
- [x] 4. SCIM 2.0 Group Sync (`ScimGroup`, `roles_for_user`)
- [x] 5. Microsoft Entra ID Claim Normalizer (`normalize_entra_claims`)
- [x] 6. Passkey / FIDO2 / WebAuthn Guard (`WebAuthnGuard`)
- [x] 7. Step-Up Authentication Freshness (`check_step_up_auth`)
- [x] 8. Conditional Access Policy (`ConditionalAccessPolicy`)
- [x] 9. Mutual TLS Client Cert Verifier (`verify_mtls_identity`)
- [x] 10. SPIFFE/SPIRE Workload Identity (`verify_spiffe_id`)
- [x] 11. OAuth 2.0 Token Exchange RFC 8693 (`build_delegation_chain`)
- [x] 12. OAuth 2.0 DPoP RFC 9449 (`DPoPValidator`)
- [x] 13. OAuth 2.0 PAR RFC 9126 (`PushedAuthRequestStore`)
- [x] 14. Continuous Access Evaluation CAEP/SSF (`CaepRevocationFeed`)
- [x] 15. Kerberos / SPNEGO Extractor (`parse_spnego_principal`)
- [x] 16. LDAP / LDAPS LDIF Sync Parser (`parse_ldif_users`)
- [x] 17. Service Account Lifecycle (`ServiceAccount`)
- [x] 18. External JWKS Cache with Stale Fallback (`JwksCache`)
- [x] 19. Certificate Revocation Checker CRL/OCSP (`CertRevocationChecker`)
- [x] 20. Multi-IdP Federation Registry (`TenantIdpRegistry`)
- [x] 21. Session Timeout & Idle Lock (`SessionManager`)
- [x] 22. Concurrent Session Limits (`SessionManager`)
- [x] 23. Anonymous / Guest Access Hard Block (`block_anonymous_principal`)
- [x] 24. Per-Agent Identity Key Registry (`AgentKeyRegistry`)
- [x] 25. Emergency Break-Glass Admin Codes (`BreakGlassManager`)

### Authorization, RBAC, ABAC & Access Governance (`sentinel_core/enterprise_authz.py`)
- [x] 26. Fine-Grained Control-Plane RBAC (`RbacEngine`, `DEFAULT_ROLES`)
- [x] 27. Custom Role Builder (`define_role`)
- [x] 28. ABAC Evaluator (`evaluate_abac`)
- [x] 29. Time-Windowed Tool Access (`is_within_access_window`)
- [x] 30. Just-in-Time Privileged Elevation (`JitElevationManager`)
- [x] 31. Dual-Control / Four-Eyes Approval (`DualControlRequest`)
- [x] 32. Segregation of Duties Conflict Detector (`detect_sod_conflicts`)
- [x] 33. Per-Business-Unit Resource Scoping (`is_in_bu_scope`)
- [x] 34. Delegated Administration (`can_delegate_permissions`)
- [x] 35. Hierarchical Policy Inheritance (`combine_inherited_decisions`)
- [x] 36. Tool-Level Parameter Constraints (`validate_parameter_constraints`)
- [x] 37. Rate-Limited Privilege Escalation (`EscalationRateLimiter`)
- [x] 38. Dynamic Risk-Score Authorization Gates (`apply_risk_gate`)
- [x] 39. Quarterly Access Certification Campaigns (`AccessCertificationCampaign`)
- [x] 40. Stale Entitlement Auto-Revocation (`find_stale_entitlements`)
- [x] 41. On-Behalf-Of Scope Downscoping (`downscope_obo`)
- [x] 42. Read-Only vs. Mutating Tool Classification (`classify_tool_mutability`)
- [x] 43. Emergency Global Read-Only Mode (`EmergencyReadOnlySwitch`)
- [x] 44. Environment-Aware Authorization (`evaluate_for_environment`)
- [x] 45. Least-Privilege Recommendations (`recommend_least_privilege`)
- [x] 46. Entitlement Diffing Across Environments (`diff_entitlements`)
- [x] 47. Agent-to-Agent Delegation Hop Caps (`check_delegation_hops`)
- [x] 48. Explicit Deny Override Semantics (`resolve_explicit_deny`)
- [x] 49. Resource Ownership Metadata Registry (`OwnershipRegistry`)
- [x] 50. Automated Offboarding Entitlement Cleanup (`offboard_user`)
