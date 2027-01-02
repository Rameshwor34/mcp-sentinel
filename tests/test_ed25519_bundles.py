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


@pytest.mark.parametrize("supervised", [False, True])
def test_signed_launch(tmp_path, supervised, monkeypatch, capsys):
    import subprocess
    import sys
    from sentinel_core.audit import AuditLedger

    private, public = keys(tmp_path)
    record = tmp_path / "approval.json"
    script = tmp_path / "child.py"
    marker = tmp_path / "launched"
    db = tmp_path / "ledger.db"
    monkeypatch.setenv("MCP_SENTINEL_DB", str(db))
    script.write_text(
        "from pathlib import Path\nimport sys\nPath(sys.argv[1]).touch()\n"
    )
    cmd = ["--", sys.executable, str(script), str(marker), "private-argument"]
    sign = [
        "launch-sign",
        "--server-id",
        "notes",
        "--private-key",
        str(private),
        "--out",
        str(record),
        "--file",
        str(script),
    ] + cmd
    assert main(sign) == 0
    assert main(sign) == 2
    assert not marker.exists()
    raw = record.read_bytes()
    assert b"private-argument" not in raw
    proxy = [
        "proxy",
        "--server-id",
        "notes",
        "--launch-record",
        str(record),
        "--launch-public-key",
        str(public),
    ]
    assert main(proxy + ["--preflight"] + cmd) == 0
    assert not marker.exists()
    assert main(proxy + ["--preflight"] + cmd + ["extra"]) == 2
    assert main(proxy[:2] + ["other"] + proxy[3:] + ["--preflight"] + cmd) == 2
    assert main(proxy[:-2] + ["--preflight"] + cmd) == 2
    record.write_bytes(raw.replace(b"notes", b"other"))
    assert main(proxy + ["--preflight"] + cmd) == 2
    record.write_bytes(raw)
    with monkeypatch.context() as changed:
        changed.chdir(tmp_path)
        assert main(proxy + ["--preflight"] + cmd) == 2
    assert "private-argument" not in capsys.readouterr().err
    for i in range(2):
        options = ["--lifecycle", str(tmp_path / f"events{i}")] if supervised else []
        run = subprocess.run(
            [sys.executable, "-m", "cli.main", *proxy, *options, *cmd],
            input="",
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert "private-argument" not in run.stderr
        if i == 0:
            assert marker.exists() and run.returncode == 0, run.stderr
            marker.unlink()
            script.write_text(script.read_text() + "# changed\n")
        else:
            assert run.returncode == 2 and not marker.exists()
            assert (
                AuditLedger(db).list_events()[0]["rule_id"] == "launch_approval_failed"
            )


def test_signed_restart(tmp_path, monkeypatch):
    import sys

    private, public = keys(tmp_path)
    marker = tmp_path / "counter"
    marker.write_text("")
    script = tmp_path / "child.py"
    script.write_text(
        "from pathlib import Path\nimport sys\nwith Path(sys.argv[1]).open('a') as f: f.write('x')\nsys.exit(1)"
    )
    settings = tmp_path / "config.json"
    settings.write_text('{"restarts":1,"restart_window_ms":3000}')
    record = tmp_path / "launch.json"
    log = tmp_path / "lifecycle"
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    cmd = ["--", sys.executable, str(script), str(marker)]
    assert (
        main(
            [
                "launch-sign",
                "--server-id",
                "test",
                "--private-key",
                str(private),
                "--out",
                str(record),
                "--file",
                str(marker),
                "--file",
                str(script),
            ]
            + cmd
        )
        == 0
    )
    assert (
        main(
            [
                "proxy",
                "--server-id",
                "test",
                "--launch-record",
                str(record),
                "--launch-public-key",
                str(public),
                "--lifecycle",
                str(log),
                "--supervision",
                str(settings),
            ]
            + cmd
        )
        == 2
    )
    assert marker.read_text() == "x"
    assert "launch_approval_failed" in log.read_text()


def test_changed_executable(tmp_path):
    private, public = keys(tmp_path)
    binary = tmp_path / "fixture.exe"
    binary.write_bytes(b"reviewed")
    record = tmp_path / "approval.json"
    cmd = ["--", str(binary)]
    assert (
        main(
            [
                "launch-sign",
                "--server-id",
                "notes",
                "--private-key",
                str(private),
                "--out",
                str(record),
            ]
            + cmd
        )
        == 0
    )
    from sentinel_core.launch import LaunchGuard

    guard = LaunchGuard(record, public)
    assert guard.check("notes", cmd[1:])
    binary.write_bytes(b"modified")
    assert not guard.check("notes", cmd[1:])
