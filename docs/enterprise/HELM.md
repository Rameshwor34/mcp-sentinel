# Run the local Command Center on Kubernetes

This chart starts the UI image on port 8420. It does not route agent calls
through the gateway. The default image name is an example. Build and verify
your own image and supply its repository and digest before deployment.

## Local checks

Run these commands from the repository root with Helm and PyYAML available.

```sh
helm lint deploy/helm/mcp-sentinel --strict
helm template demo deploy/helm/mcp-sentinel
python -m pytest tests/test_chart.py
```

Tests render the templates without deploying. An air-gap render also requires
`-f deploy/helm/mcp-sentinel/values-airgap.yaml` and a verified
`--set-string image.digest=sha256:...` containing 64 lowercase hex digits.
The digest selects a specific image. Check its origin separately.

## Access and storage

The UI has anonymous access in this chart. The default NetworkPolicy selects
only this release and allows no ingress or egress, including DNS. Use a
network-policy-capable cluster and check for other policies granting access.
For a local preview, use Kubernetes port forwarding on loopback. The service
port can change independently of the application's internal port.
For a release named demo and the default service port use
`kubectl port-forward service/demo-mcp-sentinel 8420:8420`.
Keep the UI private. Use an authenticated TLS front end before granting
network access with explicit `networkPolicy.ingress` rules.

Each default pod has its own temporary SQLite database. The autoscaler
requires cluster metrics and scales independent demo replicas. It provides
no shared state or audit durability. For one existing, writable, SQLite-safe
volume, use the following values. The chart never provisions a volume.

```yaml
replicaCount: 1
autoscaling:
  enabled: false
persistence:
  existingClaim: sentinel-local
disruptionBudget:
  enabled: false
```

This single-writer configuration uses Recreate and incurs downtime during
updates. Back up and verify the ledger before changes. For the previous
0.1.0 chart, review the rendered resource names and new instance selector
before upgrading. Migrate any temporary data separately before pod removal.
