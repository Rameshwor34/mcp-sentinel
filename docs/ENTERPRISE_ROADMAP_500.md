# MCP Sentinel — 500-Item Enterprise Roadmap (10 Passes × 50 Items)

This document tracks the phased implementation of the 500 enterprise additions inside `mcp-sentinel` while keeping the core Python 3.12+ library zero-dependency.

## Source map

The historical implementation notes below point to code for review. They do not certify delivery, interoperability or independent assurance. A test with a fixture does not verify a vendor deployment. See the [numbered requirements](#numbered-requirements) for the expanded scope.

| Pass | Scope (Items) | Status | Modules |
| :--- | :--- | :--- | :--- |
| **Pass 1** | Identity, Auth, SSO & Authorization / Access Governance (1–50) | Module available | `sentinel_core/enterprise_auth.py`, `sentinel_core/enterprise_authz.py`, `tests/test_enterprise_pass1.py` |
| **Pass 2** | Secrets, Cryptography & Protocol Completeness (51–100) | Module available | `sentinel_core/enterprise_crypto.py`, `sentinel_core/enterprise_protocol.py`, `tests/test_enterprise_pass2.py` |
| **Pass 3** | HA, Scale, Performance & Storage/DR (101–150) | Module available | `sentinel_core/enterprise_scale_storage.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 4** | Policy-as-Code, GitOps & DLP/Privacy (151–200) | Module available | `sentinel_core/enterprise_policy_dlp.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 5** | Prompt Injection, AI Security & Sandboxing (201–250) | Module available | `sentinel_core/enterprise_ai_sandbox.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 6** | Supply Chain Integrity, Threat Intel & Deception (251–300) | Module available | `sentinel_core/enterprise_supply_threat.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 7** | Audit Immutability & Compliance Frameworks (301–350) | Module available | `sentinel_core/enterprise_audit_compliance.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 8** | Observability, SIEM/SOAR & HITL Workflows (351–400) | Module available | `sentinel_core/enterprise_siem_hitl.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 9** | Fleet Discovery, Multi-Tenancy & Cloud Deployment (401–450) | Module available | `sentinel_core/enterprise_fleet_cloud.py`, `tests/test_enterprise_passes_3_to_10.py` |
| **Pass 10** | Command Center UI/UX, Accessibility & Commercial Assurance (451–500) | Module available | `sentinel_core/enterprise_ui_commercial.py`, `tests/test_enterprise_passes_3_to_10.py` |

## Engineering Integration Milestones (Post-Pass 10)
- Real HTTP/wire integration clients (`sentinel_core/enterprise_connectors.py`) — Vault, OIDC/JWKS, SCIM 2.0, Splunk HEC, Datadog, PagerDuty, Slack, Teams, ServiceNow, Jira, ClickHouse, S3 Object Lock WORM, signed webhooks with retry & DLQ.
- Runtime AI guardrails wired directly into `SentinelGatewayProcessor` (`sentinel_core/gateway.py`) — Canary trap, runaway loop/spend breaker, prompt injection/SQLi/shell/XXE/LDAP/Unicode/base64 inspection on requests and tool responses, error sanitization.
- Hardened HTTP gateway (`http_gateway.py`) & Control Plane (`server.py`) — CSP/HSTS/X-Frame-Options headers, `/healthz`, `/readyz`, `/openapi.json`, `/api/enterprise/status`, `/api/compliance/crosswalk`, `/api/ciso/kpi`, `/api/support-bundle`, `413` frame guard, HMAC decision receipts.
- 6 new CLI commands (`support-bundle`, `compliance`, `lockfile`, `wrap`, `ai-scan`, `enterprise-check`).
- Real Postgres (`psycopg` RLS) & zero-dep Redis RESP2 clients (`sentinel_core/enterprise_backends.py`).
- Production SQL/Cypher DDL, Terraform module, K8s CRDs, Helm HA/airgap templates, Enterprise Compose stack (validated via `docker compose config`), Grafana/Prometheus configs, 4 Rego packs, Security/Release CI workflows, `SECURITY.md`, OpenAPI 3.1 spec, Python/TypeScript SDKs, and 6 `docs/enterprise/` kits.

## Pass 1 Checklist (Items 1–50)

### Identity, Authentication & SSO (`sentinel_core/enterprise_auth.py`)
- 1. SAML 2.0 SSO (`SamlServiceProvider`)
- 2. OIDC SSO with PKCE (`generate_pkce_pair`, `verify_pkce`, `build_oidc_auth_url`)
- 3. SCIM 2.0 User Provisioning (`ScimDirectory`, `ScimUser`)
- 4. SCIM 2.0 Group Sync (`ScimGroup`, `roles_for_user`)
- 5. Microsoft Entra ID Claim Normalizer (`normalize_entra_claims`)
- 6. Passkey / FIDO2 / WebAuthn Guard (`WebAuthnGuard`)
- 7. Step-Up Authentication Freshness (`check_step_up_auth`)
- 8. Conditional Access Policy (`ConditionalAccessPolicy`)
- 9. Mutual TLS Client Cert Verifier (`verify_mtls_identity`)
- 10. SPIFFE/SPIRE Workload Identity (`verify_spiffe_id`)
- 11. OAuth 2.0 Token Exchange RFC 8693 (`build_delegation_chain`)
- 12. OAuth 2.0 DPoP RFC 9449 (`DPoPValidator`)
- 13. OAuth 2.0 PAR RFC 9126 (`PushedAuthRequestStore`)
- 14. Continuous Access Evaluation CAEP/SSF (`CaepRevocationFeed`)
- 15. Kerberos / SPNEGO Extractor (`parse_spnego_principal`)
- 16. LDAP / LDAPS LDIF Sync Parser (`parse_ldif_users`)
- 17. Service Account Lifecycle (`ServiceAccount`)
- 18. External JWKS Cache with Stale Fallback (`JwksCache`)
- 19. Certificate Revocation Checker CRL/OCSP (`CertRevocationChecker`)
- 20. Multi-IdP Federation Registry (`TenantIdpRegistry`)
- 21. Session Timeout & Idle Lock (`SessionManager`)
- 22. Concurrent Session Limits (`SessionManager`)
- 23. Anonymous / Guest Access Hard Block (`block_anonymous_principal`)
- 24. Per-Agent Identity Key Registry (`AgentKeyRegistry`)
- 25. Emergency Break-Glass Admin Codes (`BreakGlassManager`)

### Authorization, RBAC, ABAC & Access Governance (`sentinel_core/enterprise_authz.py`)
- 26. Fine-Grained Control-Plane RBAC (`RbacEngine`, `DEFAULT_ROLES`)
- 27. Custom Role Builder (`define_role`)
- 28. ABAC Evaluator (`evaluate_abac`)
- 29. Time-Windowed Tool Access (`is_within_access_window`)
- 30. Just-in-Time Privileged Elevation (`JitElevationManager`)
- 31. Dual-Control / Four-Eyes Approval (`DualControlRequest`)
- 32. Segregation of Duties Conflict Detector (`detect_sod_conflicts`)
- 33. Per-Business-Unit Resource Scoping (`is_in_bu_scope`)
- 34. Delegated Administration (`can_delegate_permissions`)
- 35. Hierarchical Policy Inheritance (`combine_inherited_decisions`)
- 36. Tool-Level Parameter Constraints (`validate_parameter_constraints`)
- 37. Rate-Limited Privilege Escalation (`EscalationRateLimiter`)
- 38. Dynamic Risk-Score Authorization Gates (`apply_risk_gate`)
- 39. Quarterly Access Certification Campaigns (`AccessCertificationCampaign`)
- 40. Stale Entitlement Auto-Revocation (`find_stale_entitlements`)
- 41. On-Behalf-Of Scope Downscoping (`downscope_obo`)
- 42. Read-Only vs. Mutating Tool Classification (`classify_tool_mutability`)
- 43. Emergency Global Read-Only Mode (`EmergencyReadOnlySwitch`)
- 44. Environment-Aware Authorization (`evaluate_for_environment`)
- 45. Least-Privilege Recommendations (`recommend_least_privilege`)
- 46. Entitlement Diffing Across Environments (`diff_entitlements`)
- 47. Agent-to-Agent Delegation Hop Caps (`check_delegation_hops`)
- 48. Explicit Deny Override Semantics (`resolve_explicit_deny`)
- 49. Resource Ownership Metadata Registry (`OwnershipRegistry`)
- 50. Automated Offboarding Entitlement Cleanup (`offboard_user`)

## Numbered requirements

These are concise titles from the expanded enterprise list. Run `python tools/roadmap.py --roadmap enterprise --item 241` to locate related sources. External assessments, marketplace approvals, provider accounts, hardware and commercial commitments require separate arrangements. Licensing proposals are recorded for traceability only.

### Identity and authentication

1. SAML 2.0 SSO
2. OIDC with PKCE
3. SCIM provisioning
4. SCIM group sync
5. Entra ID connector
6. WebAuthn MFA
7. Step-up authentication
8. Conditional access
9. Mutual TLS
10. SPIFFE/SPIRE
11. OAuth token exchange
12. DPoP
13. Pushed authorization requests
14. CAEP/SSF
15. Kerberos SPNEGO
16. LDAP/LDAPS sync
17. Service account lifecycle
18. JWKS caching and fallback
19. Certificate revocation
20. Multi-IdP tenant federation
21. Idle timeout
22. Concurrent session limits
23. Guest access block
24. Agent asymmetric keys
25. Break-glass recovery

### Access governance

26. Control plane RBAC
27. Custom role builder
28. ABAC
29. Time windows
30. JIT privileges
31. Four-eyes approval
32. Segregation of duties conflicts
33. Business unit scope
34. Delegated administration
35. Policy inheritance
36. Parameter constraints
37. Escalation rate limits
38. Dynamic risk gates
39. Quarterly certification
40. Stale entitlement revocation
41. OBO downscoping
42. Read/write classification
43. Emergency read-only mode
44. Environment-aware authorization
45. Least privilege recommendations
46. Entitlement diff
47. Delegation caps
48. Deny precedence
49. Resource ownership
50. Offboarding

### Secrets and keys

51. Vault
52. AWS Secrets Manager and KMS
53. Azure Key Vault
54. GCP Secret Manager and KMS
55. CyberArk Conjur
56. Secret injection
57. Dynamic database credentials
58. CMK/BYOK
59. HYOK
60. PKCS#11 HSM
61. FIPS 140-3 mode
62. Ed25519 bundle signing
63. Sigstore/Cosign
64. Key rotation
65. TLS 1.3 only
66. Post-quantum readiness
67. Encrypted cache and temporary files
68. Secret expiry alerts
69. Secret use anomalies
70. Envelope encryption
71. TPM attestation
72. Certificate enrollment
73. Cryptographic erasure
74. Entropy and leak scanning
75. Encrypted audit exports

### Protocol and proxy

76. Streamable HTTP
77. SSE
78. WebSocket
79. gRPC bridge
80. Resource inspection
81. Prompt inspection
82. Sampling governance
83. Roots boundaries
84. Elicitation
85. Progress and cancellation
86. Version pinning
87. JSON-RPC framing and size
88. Strict schema validation
89. Compression limits
90. Idempotency keys
91. Circuit breakers
92. Risk tier timeouts
93. Connection draining
94. Mesh sidecar
95. API gateway plugins
96. Corporate outbound proxy
97. Custom CA
98. Bidirectional streaming redaction
99. Error sanitization
100. Tool namespace isolation

### Performance and availability

101. Native Go/Rust proxy
102. Async I/O
103. HPA/KEDA
104. Distributed rate limits
105. Distributed kill switch
106. Multi-region active-active
107. Geo routing
108. Hot policy reload
109. Adaptive load shedding
110. Upstream pooling
111. Decision TTL cache
112. Bounded queues
113. Async audit
114. Latency and throughput benchmarks
115. Tenant quotas
116. Large payload streaming
117. Resource limits
118. Degradation modes
119. Read replicas
120. Bulk telemetry
121. Worker isolation
122. Warm sandbox pools
123. 72-hour soak and chaos tests
124. IPv6 dual stack
125. Edge mode

### Storage and recovery

126. PostgreSQL
127. Timescale partitions
128. ClickHouse
129. CockroachDB/Yugabyte
130. Managed databases
131. Zero downtime migrations
132. PgBouncer
133. Object storage archival
134. Daily backups and PITR
135. Cross-region replication
136. Restore verification
137. RPO/RTO targets
138. Neo4j/Neptune
139. Elastic/OpenSearch
140. TTL pruning
141. Checksum scrubbing
142. Parquet/Iceberg
143. Read-only disaster recovery
144. Tenant schemas
145. DBA query logs
146. Slow query telemetry
147. Snapshot import and export
148. Offline media export
149. Quota alerts
150. Lineage versioning

### Policy and GitOps

151. Embedded OPA/Rego
152. Cedar
153. Monitor-only mode
154. Canary rollout
155. GitOps sync
156. PR impact bot
157. Policy unit tests
158. Policy linting
159. Visual builder
160. Visual Rego sync
161. History and rollback
162. Expiring waivers
163. Expiry reminders
164. Industry packs
165. Natural language Rego drafts
166. Data enrichment
167. Decision traces
168. Dry-run API
169. Global kill list
170. OCI distribution
171. RBCO scheduler
172. Utility loss budget
173. Coverage metrics
174. Wasm SDK
175. Compliance tags

### Privacy and DLP

176. Purview
177. Symantec/Forcepoint/Trellix
178. Presidio
179. Nightfall/BigID
180. Format-preserving tokenization
181. Vaulted pseudonyms
182. Metadata-only logging
183. Custom regex and dictionary
184. Source code leak detection
185. OCR
186. Archive inspection
187. Persistent taint graph
188. Declassification approval
189. Residency
190. GDPR erasure
191. CCPA/CPRA
192. HIPAA de-identification
193. PAN masking and Luhn
194. MNPI
195. Placeholder templates
196. False positive review
197. Egress volume limits
198. Watermarking
199. Multilingual PII
200. PIA report

### AI content inspection

201. Indirect injection
202. Unicode and homoglyph normalization
203. Base64, hex and ROT13 inspection
204. Hidden comments
205. Semantic tool poisoning
206. Cross-tool injection
207. Goal drift
208. SQL and ORM checks
209. Shell parser
210. Traversal and symlink checks
211. DNS rebinding protection
212. XXE and deserialization guard
213. LDAP, NoSQL and template checks
214. Excessive agency
215. RAG citation integrity
216. Hallucinated calls
217. Adversarial suffix detection
218. Multi-turn exfiltration detection
219. Spend and loop limits
220. Toxicity filter
221. ONNX
222. Deterministic hybrid scoring
223. Private corpus
224. CI attack success rate gate
225. MITRE ATLAS

### Runtime isolation

226. Containerized stdio
227. gVisor/Kata
228. Firecracker
229. Wasm sandbox
230. Seccomp/AppArmor/SELinux
231. Read-only root
232. Ephemeral scratch
233. Network namespaces
234. Default-deny egress
235. Cgroups
236. Non-root execution
237. Drop capabilities
238. Windows jobs/AppContainer
239. macOS Seatbelt
240. DNS sinkhole
241. Clean child environment
242. Signed binary allowlist
243. No new privileges
244. Antivirus hook
245. eBPF monitoring
246. Distroless images
247. Reproducible binaries
248. Parser fuzzing
249. Air-gapped proxy
250. Automated quarantine

### Supply chain

251. SLSA level 3 provenance
252. Rekor
253. Registry trust scoring
254. Typosquatting detection
255. Trivy/Grype
256. SPDX and CycloneDX
257. VEX
258. License policy
259. Re-pin approval
260. Manifest diff
261. Pin rollback
262. Drift daemon
263. mcp.lock
264. Image digest enforcement
265. Private mirrors
266. Signed releases
267. Reproducible build verification
268. OpenSSF Scorecard
269. EV signing and Apple notarization
270. Post-install checks
271. Vendor risk score
272. Deprecation alerts
273. Emergency blocklist
274. Schema integrity
275. Attested manifest matching

### Threat analytics

276. STIX/TAXII
277. MISP
278. IOC history search
279. Peer baselines
280. Time and cadence
281. Markov sequences
282. Entropy and size trends
283. Adaptive thresholds
284. Feedback suppression
285. Canary tools
286. Honey credentials
287. Attack chain reconstruction
288. Blast radius simulation
289. Chokepoints
290. Red team scheduler
291. Opt-in signatures
292. IP reputation and GeoIP
293. DNS tunneling detection
294. Bot detection
295. Risk decay
296. Entity risk timeline
297. EDR correlation
298. Shadow tool clustering
299. P1 to P4 severity
300. Weekly executive brief

### Forensic audit

301. S3 Object Lock
302. Azure and GCP immutable storage
303. RFC 3161
304. Merkle checkpoints
305. Signed receipts
306. ECS/OCSF
307. CEF/LEEF
308. Legal hold
309. Retention classes
310. Session replay
311. Counterfactual replay
312. Authorized unredaction
313. Audit heartbeat alerts
314. Actor attribution
315. Signed case ZIP
316. Log cost forecasting
317. Monotonic timestamps and UTC
318. Clock drift
319. Audit access logging
320. Kafka, Event Hubs and Pub/Sub
321. Deduplication IDs
322. Schema registry
323. Tenant verbosity
324. W3C Trace Context
325. Daily integrity checks

### Compliance

326. SOC 2 evidence
327. ISO 27001
328. ISO 42001
329. NIST AI RMF
330. NIST 800-53
331. FedRAMP readiness
332. EU AI Act
333. DORA
334. HIPAA
335. PCI DSS
336. SOX
337. GLBA
338. FINRA and SEC
339. MAS and PRA
340. OWASP LLM
341. Agent risk tiers
342. Promotion approval
343. Control drift
344. SIG/CAIQ
345. DPA templates
346. Exceptions
347. Auditor portal
348. PDF and XLSX workbooks
349. AI inventory
350. Cross-framework mapping

### Observability

351. Splunk HEC
352. Microsoft Sentinel
353. Datadog
354. Elastic and Kibana
355. QRadar
356. CrowdStrike
357. Google SecOps
358. Sumo and Panther
359. Dynatrace and New Relic
360. PagerDuty and Opsgenie
361. SOAR playbooks
362. OTel traces
363. OTel metrics and logs
364. Grafana
365. Alertmanager
366. Synthetic probes
367. SLO budget
368. Latency heatmaps
369. Event stream
370. Alert grouping
371. Webhook deep links
372. Sampling
373. Health endpoint
374. Webhook retry and dead letters
375. Webhook signatures

### Approval workflows

376. Slack
377. Teams
378. ServiceNow
379. Jira
380. Multi-stage approvals
381. Amount escalation
382. Timeout denial
383. Delegates
384. Mobile push
385. Card context
386. Session grants
387. Justification
388. Ticket closure
389. Backup escalation
390. Turnaround analytics
391. Dry-run simulation
392. Email fallback
393. Policy and manifest binding
394. Fatigue limits
395. Bulk pins
396. Post-execution verification
397. Queue RBAC
398. Localized cards
399. Callback API
400. Emergency runbooks

### Fleet and developer tools

401. Shadow discovery
402. GitHub and GitLab scan
403. Admission webhook
404. Approved catalog
405. Onboarding requests
406. Intake checks
407. Jamf
408. Intune and SCCM
409. Ansible, Puppet and Chef
410. Fleet dashboard
411. VS Code and Cursor extension
412. Pre-commit and CI action
413. Auto-wrap
414. Config distribution
415. Bypass drift
416. Developer playground
417. Python, TypeScript and Go SDKs
418. LangChain, LangGraph, CrewAI and AutoGen
419. OpenAI and Anthropic wrappers
420. CLI wizard
421. Stable and LTS channels
422. Offline validation
423. Retirement
424. Catalog usage
425. OpenAPI portal

### Deployment

426. Tenant isolation
427. Terraform provider
428. Pulumi and Crossplane
429. Kubernetes operator
430. OpenShift certification
431. AWS Marketplace
432. Azure Marketplace
433. GCP Marketplace
434. Offline installer
435. Registry mirroring
436. Restricted pods
437. Istio and Linkerd
438. VM, AMI and OVA
439. CloudFormation and Bicep
440. Zero egress tests
441. Promotion pipeline
442. Rolling upgrades
443. Single tenant SaaS
444. Region selector
445. PR previews
446. Private endpoints
447. Ingress options
448. White labeling
449. Pod disruption budgets
450. Smoke tests

### Command Center

451. Multi-user login
452. WCAG and Section 508
453. VPAT
454. Internationalization and RTL
455. CISO dashboard
456. PDF and CSV email
457. Advanced filters
458. Saved deep links
459. Large graph virtualization
460. Attack path player
461. Policy and manifest diff
462. Command palette
463. Widget layouts
464. KPI drilldown
465. Inline docs
466. Content security policy
467. Responsive layout
468. Dark, light and high contrast modes
469. Notification inbox
470. Remediation checklist
471. UI audit
472. Keyboard navigation and focus traps
473. First run tour
474. Degraded status banner
475. Printable postmortem

### Commercial and assurance

476. Independent penetration test
477. Disclosure and bounty program
478. Threat model and whitepaper
479. Commercial license and SLA
480. Edition flags
481. Offline licensing
482. Metering and chargeback
483. Support bundle
484. Security advisories and SLA
485. LTS policy
486. Deprecation guarantees
487. Migration playbooks
488. Architecture library
489. Partner certification
490. Migration importers
491. ROI calculator
492. 14-day evaluation playbook
493. Admin training and certification
494. Trust center and status page
495. Customer advisory board
496. Benchmark papers
497. Chaos guide
498. EULA, DPA and insurance
499. Account management tools
500. Standards commitment
