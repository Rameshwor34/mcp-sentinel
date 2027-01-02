"""Optional signing, detached verification and live policy reload."""

import json
import pytest

from cli.main import main
from sentinel_core.policy import ReloadingPolicy
from sentinel_core.signed_policy import VerifiedLoader

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


def keys(folder):
    private = Ed25519PrivateKey.generate()
    pem = serialization.Encoding.PEM
    secret = folder / "sign.pem"
    public = folder / "verify.pem"
    secret.write_bytes(
        private.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    public.write_bytes(
        private.public_key().public_bytes(
            pem, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return secret, public


@pytest.fixture
def bundle(tmp_path):
    secret, public = keys(tmp_path)
    folder = tmp_path / "rules"
    folder.mkdir()
    policy = folder / "active.json"
    policy.write_text('{"default_allow_tools":false}')
    (folder / "base.rego").write_text("package demo")
    manifest = tmp_path / "signed.json"
    sign = [
        "bundle-sign",
        "--dir",
        str(folder),
        "--private-key",
        str(secret),
        "--out",
        str(manifest),
    ]
    verify = [
        "bundle-verify",
        "--dir",
        str(folder),
        "--public-key",
        str(public),
        "--manifest",
        str(manifest),
    ]
    assert main(sign) == 0
    return policy, manifest, public, sign, verify


def test_ed25519_directory(bundle, tmp_path, capsys):
    policy, manifest, public, sign, verify = bundle
    assert main(verify) == 0
    assert main(sign) == 2
    assert main(sign[:-1] + [str(policy.parent / "self.json")]) == 2
    other = tmp_path / "other"
    other.mkdir()
    _, wrong = keys(other)
    assert main(verify[:4] + [str(wrong)] + verify[5:]) == 1
    raw = manifest.read_text()
    data = json.loads(raw)
    data["payload"]["bundle_version"] = "unsigned-version"
    manifest.write_text(json.dumps(data))
    assert main(verify) == 1
    manifest.write_text(raw)
    (policy.parent / "base.rego").unlink()
    assert main(verify) == 1
    assert "PRIVATE KEY" not in capsys.readouterr().out


def test_verified_reload(bundle):
    policy, manifest, public, sign, verify = bundle
    engine = ReloadingPolicy(policy, VerifiedLoader(manifest, public))

    def rule():
        return engine.evaluate_tool_call("docs", "read", {}).rule_id

    assert rule() == "default_deny_unlisted_tool"
    policy.write_text('{"default_allow_tools":true}')
    assert rule() == "policy_unavailable"
    assert engine.filter_roots([{"uri": "file:///work"}]) == []
    assert engine.evaluate_resource_read("file:///work").rule_id == "policy_unavailable"
    assert (
        engine.evaluate_sampling_request("docs", {"maxTokens": 3}).rule_id
        == "policy_unavailable"
    )
    assert engine.evaluate_elicitation("Hello").rule_id == "policy_unavailable"
    manifest.unlink()
    assert main(sign) == 0
    assert main(verify) == 0
    assert rule() == "policy_allow"
    keys(public.parent)
    manifest.unlink()
    assert main(sign) == 0
    assert rule() == "policy_unavailable"
    assert main(verify) == 0
    manifest.write_text("{}")
    assert rule() == "policy_unavailable"


@pytest.mark.parametrize("mode", ["proxy", "http-proxy"])
def test_proxy_signature_required(bundle, mode, monkeypatch):
    policy, manifest, public, sign, verify = bundle
    seen = []

    def intercept(**kwargs):
        seen.append(kwargs["policy"].evaluate_tool_call("docs", "read", {}).rule_id)
        return 0

    monkeypatch.setattr("cli.main.run_http_gateway", intercept)
    monkeypatch.setattr("cli.main.run_stdio_proxy", intercept)
    args = [
        mode,
        "--server-id",
        "docs",
        "--policy-file",
        str(policy),
        "--policy-public-key",
        str(public),
    ]
    if mode == "http-proxy":
        args += ["--upstream", "http://127.0.0.1:8080"]
    assert main(args) == 2
    args += ["--policy-manifest", str(manifest), "--reload-policy"]
    assert main(args) == 0
    policy.write_text('{"default_allow_tools":true}')
    assert main(args) == 2
    assert seen == ["default_deny_unlisted_tool"]


def test_reject_bundled_private_key(bundle, tmp_path):
    policy, manifest, public, sign, verify = bundle
    secret, _ = keys(policy.parent)
    args = sign.copy()
    args[args.index("--private-key") + 1] = str(secret)
    args[-1] = str(tmp_path / "rejected.json")
    assert main(args) == 2
    assert not (tmp_path / "rejected.json").exists()


def test_signed_policy_check(bundle):
    policy, manifest, public, _, _ = bundle
    command = [
        "policy-check",
        "--policy-file",
        str(policy),
        "--policy-manifest",
        str(manifest),
        "--policy-public-key",
        str(public),
    ]
    assert main(command) == 0
    policy.write_text('{"default_allow_tools":true}')
    assert main(command) == 2
