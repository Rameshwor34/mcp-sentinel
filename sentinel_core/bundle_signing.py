"""
Cryptographic signing & verification for MCP Sentinel policy bundles.

Ensures the Trusted Computing Base (TCB) only loads integrity-verified,
version-controlled policy bundles — blocking tampered or unsigned rule injection.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Dict, Tuple

from .models import utc_now_iso


def compute_policy_dir_digest(policy_dir: Path) -> Tuple[str, Dict[str, str]]:
    """Compute a deterministic SHA-256 manifest across all `.rego` and `.json` files."""
    files: Dict[str, str] = {}
    for p in sorted(policy_dir.rglob("*")):
        if p.is_file() and p.suffix in (".rego", ".json"):
            rel = p.relative_to(policy_dir).as_posix()
            files[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"))
    root_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return root_digest, files


def sign_policy_bundle(policy_dir: Path, signing_secret: str, version: str = "1.0.0") -> Dict[str, Any]:
    """Produce a signed HMAC-SHA256 policy bundle manifest."""
    root_digest, files = compute_policy_dir_digest(policy_dir)
    payload = {
        "bundle_version": version,
        "signed_at": utc_now_iso(),
        "root_sha256": root_digest,
        "files": files,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "algorithm": "HMAC-SHA256",
        "payload": payload,
        "signature": sig,
    }


def verify_policy_bundle(
    policy_dir: Path, bundle_manifest: Dict[str, Any], signing_secret: str
) -> Tuple[bool, str]:
    """Verify both the HMAC signature and every on-disk policy file hash."""
    if bundle_manifest.get("algorithm") != "HMAC-SHA256":
        return False, "unsupported_signature_algorithm"
    payload = bundle_manifest.get("payload")
    provided_sig = str(bundle_manifest.get("signature", ""))
    if not isinstance(payload, dict) or not provided_sig:
        return False, "malformed_bundle_manifest"

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return False, "invalid_bundle_signature"

    current_root, current_files = compute_policy_dir_digest(policy_dir)
    if current_root != payload.get("root_sha256"):
        return False, "policy_content_drift_detected"
    if current_files != payload.get("files"):
        return False, "policy_file_manifest_mismatch"
    return True, "ok"
