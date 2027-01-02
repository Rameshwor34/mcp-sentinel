# Enterprise Disaster Recovery & Air-Gapped Operations Runbook

## 1. Recovery Objectives
- **RPO Target:** ≤ 5 minutes (`BackupManager.rpo_seconds = 300`, PostgreSQL WAL/PITR archiving + S3 Object Lock).
- **RTO Target:** ≤ 15 minutes (`BackupManager.rto_seconds = 900`, Helm multi-AZ rollout + replica promotion).

## 2. Emergency Kill Switch Procedure
1. Trigger cluster-wide halt via `GlobalKillSwitchBus.broadcast_halt("*")` or HTTP gateway kill switch.
2. Verify `/health` reports `"halted": true` on all gateway replicas.
3. Preserve evidence with `sentinel audit verify` and export via `sentinel export-otel --limit 10000 --out incident_otel.json`.
4. Collect redacted diagnostics: `sentinel support-bundle --out support_bundle.json`.

## 3. Backup Verification & Restore
1. Confirm daily PostgreSQL snapshot checksum and S3 Object Lock retention status.
2. Restore into isolated recovery cluster using `deploy/sql/001_postgresql_schema.sql`.
3. Run `sentinel enterprise-check` and `curl -fsS http://127.0.0.1:8420/readyz`.

## 4. Air-Gapped Offline Deployment Steps
1. Mirror container image into internal registry (`registry.internal.corp/security/mcp-sentinel`).
2. Set `image.repository` and the verified `image.digest` in `deploy/helm/mcp-sentinel/values-airgap.yaml`. See the [chart guide](HELM.md) for storage and network prerequisites.
3. Install chart with default-deny egress `NetworkPolicy` enabled:
   `helm upgrade --install mcp-sentinel deploy/helm/mcp-sentinel -f deploy/helm/mcp-sentinel/values-airgap.yaml`
4. Confirm zero outbound traffic outside explicitly allowlisted internal endpoints.
