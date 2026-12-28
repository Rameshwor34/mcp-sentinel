# 14-Day Fortune 500 Enterprise POC Playbook

- **Days 1–2 (Discovery & Baseline):** Run `sentinel scan --json`, `sentinel lockfile`, and `sentinel wrap` on a pilot developer group.
- **Days 3–5 (Staging Stack):** Launch `docker compose -f deploy/docker-compose.enterprise.yml up -d` (PostgreSQL, Redis, Vault, ClickHouse, Prometheus, Grafana).
- **Days 6–8 (Policy & DLP Validation):** Run `sentinel eval --compare-baselines`, `sentinel ai-scan`, and replay historical logs with `sentinel replay`.
- **Days 9–11 (SIEM & HITL Wiring):** Point `SplunkHecClient`, `PagerDutyEventsClient`, and `SlackApprovalClient` / `TeamsWebhookClient` to staging endpoints.
- **Days 12–14 (GRC & Sign-Off):** Export `sentinel compliance`, `sentinel gov --format markdown`, `sentinel audit verify`, and `sentinel support-bundle`.
