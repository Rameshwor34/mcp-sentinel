# Cloud Marketplace Listing Kit (AWS, Azure & GCP)

> Ready-to-submit engineering metadata for AWS Marketplace (EKS/ECS), Azure Marketplace (AKS), and GCP Marketplace (GKE). Final submission requires publisher verification inside each cloud partner portal.

## 1. Product Summary
- **Product Name:** MCP Sentinel Enterprise — Zero-Trust Security Gateway for MCP & AI Agents
- **Categories:** Security / AI & Machine Learning Governance / API & Runtime Security
- **Container Image:** `ghcr.io/rameshwor34/mcp-sentinel:0.1.0` (non-root UID `10001`, read-only rootfs)
- **Helm Chart:** `deploy/helm/mcp-sentinel/`
- **IaC Module:** `deploy/terraform/` (AWS KMS CMK, S3 Object Lock WORM, Secrets Manager, least-privilege IAM)

## 2. Deployment Topologies
| Cloud | Target Service | Commitment Eligibility | Reference Artifacts |
| :--- | :--- | :--- | :--- |
| **AWS** | EKS / ECS Fargate + RDS PostgreSQL + S3 Object Lock | AWS EDP | `deploy/terraform/`, `deploy/helm/mcp-sentinel/` |
| **Azure** | AKS + Azure DB for PostgreSQL + Immutable Blob | Azure MACC | `deploy/helm/mcp-sentinel/`, `deploy/sql/001_postgresql_schema.sql` |
| **GCP** | GKE Autopilot + Cloud SQL PG + Bucket Lock | GCP Commit | `deploy/helm/mcp-sentinel/`, `deploy/sql/001_postgresql_schema.sql` |

## 3. Metering Dimensions (`sentinel_core/enterprise_ui_commercial.py`)
- `managed_agents` (monthly active AI agent identities)
- `protected_mcp_servers` (registered servers in `ApprovedMcpCatalog`)
- `tool_calls_1k` (thousands of inspected JSON-RPC tool invocations via `UsageMeter`)

## 4. Suggested Commercial Tiers
- **OSS Core (Apache 2.0):** `scan`, `pin`, `proxy`, `audit`, `graph`, `eval`
- **Enterprise Annual:** OSS + SSO/SAML/SCIM, WORM archival, HA cluster, BYOK/CMK, SIEM/SOAR connectors, Slack/Teams HITL, SLA support
