"""Render Helm locally. Never contact a Kubernetes cluster."""

from pathlib import Path
import shutil
import subprocess

import pytest

yaml = pytest.importorskip("yaml")
CHART = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "mcp-sentinel"
HELM = shutil.which("helm")
pytestmark = pytest.mark.skipif(not HELM, reason="Helm unavailable")


def render(*args, release="demo", failure=False):
    proc = subprocess.run(
        [HELM, "template", release, str(CHART), *args],
        text=True,
        capture_output=True,
        timeout=20,
    )
    if failure:
        assert proc.returncode != 0
        return proc.stderr
    assert proc.returncode == 0, proc.stderr
    documents = list(yaml.safe_load_all(proc.stdout))
    return {doc["kind"]: doc for doc in documents if doc}


def test_release_routing():
    docs = render("--set", "service.port=9080")
    deployment = docs["Deployment"]
    pod = deployment["spec"]["template"]
    labels = pod["metadata"]["labels"]
    assert labels["app.kubernetes.io/instance"] == "demo"
    assert render(release="second")["Service"]["spec"]["selector"] != labels
    assert deployment["spec"]["selector"]["matchLabels"] == labels
    assert docs["PodDisruptionBudget"]["spec"]["selector"]["matchLabels"] == labels
    assert docs["NetworkPolicy"]["spec"]["podSelector"]["matchLabels"] == labels
    service = docs["Service"]["spec"]
    assert service["selector"] == labels
    assert service["ports"][0]["port"] == 9080
    port = pod["spec"]["containers"][0]["ports"][0]
    assert (
        port["name"] == service["ports"][0]["targetPort"]
        and port["containerPort"] == 8420
    )
    hpa = docs["HorizontalPodAutoscaler"]["spec"]
    assert hpa["scaleTargetRef"]["name"] == deployment["metadata"]["name"]
    assert "replicas" not in deployment["spec"]
    assert hpa["minReplicas"] == 2


def test_restricted_pod_and_network():
    docs = render()
    spec = docs["Deployment"]["spec"]["template"]["spec"]
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    container = spec["containers"][0]
    opts = container["securityContext"]
    assert opts["runAsNonRoot"] and opts["runAsUser"] > 0
    assert opts["readOnlyRootFilesystem"] and not opts["allowPrivilegeEscalation"]
    assert opts["capabilities"]["drop"] == ["ALL"]
    assert container["readinessProbe"]["httpGet"]["path"] == "/readyz"
    assert container["livenessProbe"]["httpGet"]["path"] == "/healthz"
    net = docs["NetworkPolicy"]["spec"]
    assert net["egress"] == net["ingress"] == []
    assert set(net["policyTypes"]) == {"Ingress", "Egress"}


def test_airgap_digest():
    opts = ["-f", str(CHART / "values-airgap.yaml")]
    assert "image.digest" in render(*opts, failure=True)
    assert "image.digest" in render(
        *opts, "--set-string", "image.digest=sha256:abc", failure=True
    )
    digest = "sha256:" + "1" * 64
    docs = render(*opts, "--set-string", "image.digest=" + digest)
    image = docs["Deployment"]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert image == "registry.internal.corp/security/mcp-sentinel@" + digest
    assert docs["NetworkPolicy"]["spec"]["egress"] == []


def test_single_writer():
    claim = "persistence.existingClaim=local-data"
    assert "SQLite claim" in render("--set", claim, failure=True)
    assert "SQLite claim" in render(
        "--set", claim + ",autoscaling.enabled=false", failure=True
    )
    docs = render(
        "--set",
        claim
        + ",autoscaling.enabled=false,replicaCount=1,disruptionBudget.enabled=false",
    )
    assert "HorizontalPodAutoscaler" not in docs and "PodDisruptionBudget" not in docs
    spec = docs["Deployment"]["spec"]
    assert spec["replicas"] == 1 and spec["strategy"]["type"] == "Recreate"
    assert (
        spec["template"]["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"]
        == "local-data"
    )
