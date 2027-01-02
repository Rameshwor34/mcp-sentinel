"""Optional Ed25519 policy manifests. Trust anchors come from the operator."""

import hashlib
import json
from pathlib import Path

from .models import utc_now_iso

CONTEXT = b"mcp-sentinel/policy-manifest/v1\0"
ALGORITHM = "Ed25519"
LIMIT = 4 * 1024 * 1024


def read_bytes(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("File too large")
    return raw


def key_from_file(path, private=False):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        from cryptography.exceptions import UnsupportedAlgorithm
    except ImportError as exc:
        raise ValueError("Install the signing extra") from exc
    raw = read_bytes(path)
    try:
        if private:
            key = serialization.load_pem_private_key(raw, password=None)
            if isinstance(key, Ed25519PrivateKey):
                return key
        else:
            key = serialization.load_pem_public_key(raw)
            if isinstance(key, Ed25519PublicKey):
                return key
    except UnsupportedAlgorithm as exc:
        raise ValueError("Unsupported key") from exc
    raise ValueError("Expected an Ed25519 key")


def message(payload):
    return CONTEXT + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")


def inventory(folder):
    if not folder.is_dir() or folder.is_symlink():
        raise ValueError("Invalid bundle directory")
    files = {}
    for path in folder.rglob("*"):
        if path.is_symlink():
            raise ValueError("Bundle contains a symbolic link")
        if path.suffix in (".rego", ".json") and not path.is_dir():
            files[path.relative_to(folder).as_posix()] = hashlib.sha256(
                read_bytes(path)
            ).hexdigest()
    if not files:
        raise ValueError("No policies")
    return files


def sign(folder, key_file, version):
    if key_file.resolve().is_relative_to(folder.resolve()):
        raise ValueError("Signing key must be outside the bundle")
    key = key_from_file(key_file, private=True)
    payload = dict(
        bundle_version=version, signed_at=utc_now_iso(), files=inventory(folder)
    )
    manifest = dict(
        algorithm=ALGORITHM, payload=payload, signature=key.sign(message(payload)).hex()
    )
    if len(json.dumps(manifest, indent=2).encode("utf8")) > LIMIT:
        raise ValueError("Manifest too large")
    return manifest


def unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate fields")
    return data


def authenticate(path, public_key):
    from cryptography.exceptions import InvalidSignature

    manifest = json.loads(read_bytes(path).decode("utf8"), object_pairs_hook=unique)
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"algorithm", "payload", "signature"}
        or manifest["algorithm"] != ALGORITHM
    ):
        raise ValueError("Invalid signed manifest")
    payload = manifest["payload"]
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
        raise ValueError("Invalid payload")
    try:
        public_key.verify(bytes.fromhex(manifest["signature"]), message(payload))
    except InvalidSignature as exc:
        raise ValueError("Invalid signature") from exc
    return payload["files"]


def verify(folder, manifest, key_file):
    files = authenticate(manifest, key_from_file(key_file))
    return files == inventory(folder)


class VerifiedLoader:
    """Verify the selected top-level JSON file and parse only those exact bytes."""

    def __init__(self, manifest, key_path):
        self.manifest = Path(manifest).absolute()
        self.key = key_from_file(key_path)

    def __call__(self, path):
        from .policy import parse_policy

        files = authenticate(self.manifest, self.key)
        data = read_bytes(path)
        if (
            path.suffix != ".json"
            or files.get(path.name) != hashlib.sha256(data).hexdigest()
        ):
            raise ValueError("Policy not covered by the signed manifest")
        return parse_policy(data.decode("utf-8-sig"))
