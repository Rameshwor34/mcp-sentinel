"""
Enterprise Secrets Management, Cryptography & Key Lifecycle (Roadmap Pass 2: Items 51-75).

Zero-dependency Python 3.12+ reference implementations covering:
  51. HashiCorp Vault secret provider adapter interface & mock store
  52. AWS Secrets Manager / KMS adapter interface
  53. Azure Key Vault adapter interface
  54. Google Cloud Secret Manager / KMS adapter interface
  55. CyberArk Conjur adapter interface
  56. Zero-knowledge secret injection into outbound headers/args
  57. Short-lived dynamic database credential generator
  58. Customer-Managed Encryption Keys (CMK/BYOK) key wrapper
  59. Hold-Your-Own-Key (HYOK) external decrypt callback contract
  60. HSM (PKCS#11) signing provider abstraction
  61. FIPS 140-3 mode policy guard (blocks MD5/SHA1/RC4/weak keys)
  62. Asymmetric bundle signing envelope (versioned detached signature)
  63. Sigstore / Cosign bundle verification record checker
  64. Automated dual-key rotation with grace period
  65. TLS 1.3-only SSLContext policy builder
  66. Post-Quantum Cryptography (PQC) hybrid metadata envelope
  67. Encrypted local cache (stream XOR + HMAC-SHA256 authenticated envelope)
  68. Automated secret expiry alert scanner
  69. Secret usage anomaly detector (unexpected tool/IP)
  70. Envelope encryption (DEK wrapped by KEK) per tenant
  71. Hardware root-of-trust (TPM) boot measurement verifier
  72. Certificate auto-enrollment (ACME/EST) state tracker
  73. Cryptographic erasure ("crypto-shredding") tenant key destroyer
  74. Secret entropy & vendor token leak scanner
  75. Encrypted audit export packaging envelope
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Protocol, Set, Tuple


# ---------------------------------------------------------------------------
# 51-55. Enterprise Secret Provider Adapters
# ---------------------------------------------------------------------------
class SecretProvider(Protocol):
    name: str

    def get_secret(self, path: str) -> Optional[str]: ...
    def put_secret(self, path: str, value: str) -> None: ...


class BaseSecretAdapter:
    """In-memory adapter representing external secret backends for local/test use."""

    def __init__(self, name: str, endpoint: str = "", initial: Optional[Dict[str, str]] = None) -> None:
        self.name = name
        self.endpoint = endpoint
        self._store: Dict[str, str] = dict(initial or {})

    def get_secret(self, path: str) -> Optional[str]:
        return self._store.get(path)

    def put_secret(self, path: str, value: str) -> None:
        self._store[path] = value


class VaultSecretAdapter(BaseSecretAdapter):
    def __init__(self, endpoint: str = "https://vault.internal", initial: Optional[Dict[str, str]] = None) -> None:
        super().__init__("hashicorp_vault", endpoint, initial)


class AwsSecretsAdapter(BaseSecretAdapter):
    def __init__(self, region: str = "us-east-1", initial: Optional[Dict[str, str]] = None) -> None:
        super().__init__("aws_secrets_manager", f"secretsmanager.{region}.amazonaws.com", initial)


class AzureKeyVaultAdapter(BaseSecretAdapter):
    def __init__(self, vault_url: str = "https://corp.vault.azure.net", initial: Optional[Dict[str, str]] = None) -> None:
        super().__init__("azure_key_vault", vault_url, initial)


class GcpSecretAdapter(BaseSecretAdapter):
    def __init__(self, project_id: str = "corp-prod", initial: Optional[Dict[str, str]] = None) -> None:
        super().__init__("gcp_secret_manager", f"projects/{project_id}", initial)


class CyberArkConjurAdapter(BaseSecretAdapter):
    def __init__(self, appliance_url: str = "https://conjur.internal", initial: Optional[Dict[str, str]] = None) -> None:
        super().__init__("cyberark_conjur", appliance_url, initial)


# ---------------------------------------------------------------------------
# 56. Zero-Knowledge Secret Injection
# ---------------------------------------------------------------------------
def inject_secrets_from_placeholders(
    payload: Dict[str, Any],
    provider: SecretProvider,
    prefix: str = "secret://",
) -> Dict[str, Any]:
    """Resolve `secret://<path>` placeholders only at the outbound proxy boundary."""
    resolved: Dict[str, Any] = {}
    for k, v in payload.items():
        if isinstance(v, str) and v.startswith(prefix):
            secret_val = provider.get_secret(v[len(prefix) :])
            if secret_val is None:
                raise KeyError(f"Secret not found: {v}")
            resolved[k] = secret_val
        elif isinstance(v, dict):
            resolved[k] = inject_secrets_from_placeholders(v, provider, prefix)
        else:
            resolved[k] = v
    return resolved


# ---------------------------------------------------------------------------
# 57. Short-Lived Dynamic Database Credentials
# ---------------------------------------------------------------------------
@dataclass
class DynamicDbCredential:
    username: str
    password: str
    database: str
    expires_at: int

    def is_expired(self, now: Optional[int] = None) -> bool:
        return int(now if now is not None else time.time()) >= self.expires_at


def issue_dynamic_db_credential(database: str, role: str, ttl_sec: int = 900, now: Optional[int] = None) -> DynamicDbCredential:
    ts = int(now if now is not None else time.time())
    return DynamicDbCredential(
        username=f"v_{role}_{secrets.token_hex(4)}",
        password=secrets.token_urlsafe(24),
        database=database,
        expires_at=ts + ttl_sec,
    )


# ---------------------------------------------------------------------------
# 58-59 & 70 & 73. CMK/BYOK, HYOK, Envelope Encryption & Crypto-Shredding
# ---------------------------------------------------------------------------
def _xor_keystream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    block_idx = 0
    pos = 0
    while pos < len(data):
        stream = hashlib.sha256(key + nonce + block_idx.to_bytes(4, "big")).digest()
        take = min(len(stream), len(data) - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ stream[i]
        pos += take
        block_idx += 1
    return bytes(out)


def encrypt_envelope(plaintext: bytes, key: bytes) -> Dict[str, str]:
    """Authenticated zero-dependency envelope using SHA-256 CTR stream + HMAC-SHA256."""
    nonce = secrets.token_bytes(16)
    ct = _xor_keystream(plaintext, key, nonce)
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return {
        "alg": "SHA256-CTR-HMAC",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_envelope(envelope: Dict[str, str], key: bytes) -> bytes:
    nonce = base64.b64decode(envelope["nonce"])
    ct = base64.b64decode(envelope["ct"])
    tag = base64.b64decode(envelope["tag"])
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("envelope_auth_tag_mismatch")
    return _xor_keystream(ct, key, nonce)


class TenantKeyManager:
    """Manages per-tenant DEKs wrapped by a CMK/KEK, with crypto-shredding support."""

    def __init__(self, master_kek: bytes) -> None:
        self._kek = master_kek
        self._wrapped_deks: Dict[str, Dict[str, str]] = {}

    def ensure_tenant_dek(self, tenant_id: str) -> bytes:
        if tenant_id not in self._wrapped_deks:
            dek = secrets.token_bytes(32)
            self._wrapped_deks[tenant_id] = encrypt_envelope(dek, self._kek)
            return dek
        return decrypt_envelope(self._wrapped_deks[tenant_id], self._kek)

    def shred_tenant_key(self, tenant_id: str) -> bool:
        return self._wrapped_deks.pop(tenant_id, None) is not None

    def encrypt_for_tenant(self, tenant_id: str, plaintext: bytes) -> Dict[str, str]:
        return encrypt_envelope(plaintext, self.ensure_tenant_dek(tenant_id))

    def decrypt_for_tenant(self, tenant_id: str, envelope: Dict[str, str]) -> bytes:
        if tenant_id not in self._wrapped_deks:
            raise KeyError("tenant_key_shredded_or_missing")
        dek = decrypt_envelope(self._wrapped_deks[tenant_id], self._kek)
        return decrypt_envelope(envelope, dek)


class HyokDecryptGateway:
    """Delegates decryption strictly to a customer-owned external callback."""

    def __init__(self, external_decrypt_fn: Callable[[Dict[str, str]], bytes]) -> None:
        self._fn = external_decrypt_fn

    def decrypt(self, envelope: Dict[str, str]) -> bytes:
        return self._fn(envelope)


# ---------------------------------------------------------------------------
# 60. HSM (PKCS#11) Signing Abstraction
# ---------------------------------------------------------------------------
class HsmSigner:
    """Abstraction over a PKCS#11 HSM slot (backed by injected key handle)."""

    def __init__(self, slot_id: str, key_label: str, backing_secret: bytes) -> None:
        self.slot_id = slot_id
        self.key_label = key_label
        self._secret = backing_secret

    def sign(self, data: bytes) -> str:
        return hmac.new(self._secret, data, hashlib.sha256).hexdigest()

    def verify(self, data: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(data), signature)


# ---------------------------------------------------------------------------
# 61. FIPS 140-3 Mode Policy Guard
# ---------------------------------------------------------------------------
_DISALLOWED_FIPS_ALGS = {"md5", "sha1", "rc4", "des", "3des"}


def check_fips_algorithm(algorithm: str, min_symmetric_bits: int = 256) -> Tuple[bool, str]:
    alg = algorithm.strip().lower()
    if alg in _DISALLOWED_FIPS_ALGS:
        return False, f"fips_disallowed_algorithm:{alg}"
    if alg.startswith("aes-") and alg.endswith("128") and min_symmetric_bits > 128:
        return False, "fips_insufficient_key_length"
    return True, "ok"


# ---------------------------------------------------------------------------
# 62 & 63. Detached Bundle Signing Envelope & Sigstore Verification Record
# ---------------------------------------------------------------------------
def create_signed_bundle_envelope(payload: Dict[str, Any], key_id: str, signing_key: bytes, pqc_hybrid_alg: str = "") -> Dict[str, Any]:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    env: Dict[str, Any] = {
        "schema": "mcp-sentinel.bundle/v2",
        "key_id": key_id,
        "alg": "HMAC-SHA256",
        "payload_sha256": hashlib.sha256(canonical).hexdigest(),
        "signature": sig,
        "payload": payload,
    }
    if pqc_hybrid_alg:
        env["pqc_hybrid"] = {"alg": pqc_hybrid_alg, "status": "advisory_metadata"}
    return env


def verify_sigstore_record(record: Dict[str, Any], required_issuer: str) -> Tuple[bool, str]:
    if not record.get("rekor_log_index"):
        return False, "missing_rekor_transparency_entry"
    if record.get("oidc_issuer") != required_issuer:
        return False, "sigstore_issuer_mismatch"
    if not record.get("digest"):
        return False, "missing_artifact_digest"
    return True, "ok"


# ---------------------------------------------------------------------------
# 64. Automated Dual-Key Rotation with Grace Period
# ---------------------------------------------------------------------------
class KeyRotationRing:
    def __init__(self, initial_key_id: str, initial_secret: bytes) -> None:
        self.active_key_id = initial_key_id
        self._keys: Dict[str, Tuple[bytes, Optional[int]]] = {initial_key_id: (initial_secret, None)}

    def rotate(self, new_key_id: str, new_secret: bytes, grace_sec: int = 3600, now: Optional[int] = None) -> None:
        ts = int(now if now is not None else time.time())
        old_secret, _ = self._keys[self.active_key_id]
        self._keys[self.active_key_id] = (old_secret, ts + grace_sec)
        self._keys[new_key_id] = (new_secret, None)
        self.active_key_id = new_key_id

    def sign(self, data: bytes) -> Tuple[str, str]:
        secret, _ = self._keys[self.active_key_id]
        return self.active_key_id, hmac.new(secret, data, hashlib.sha256).hexdigest()

    def verify(self, key_id: str, data: bytes, signature: str, now: Optional[int] = None) -> bool:
        ts = int(now if now is not None else time.time())
        entry = self._keys.get(key_id)
        if not entry:
            return False
        secret, exp = entry
        if exp is not None and ts > exp:
            return False
        return hmac.compare_digest(hmac.new(secret, data, hashlib.sha256).hexdigest(), signature)


# ---------------------------------------------------------------------------
# 65. TLS 1.3-Only SSLContext Policy Builder
# ---------------------------------------------------------------------------
def build_tls13_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


# ---------------------------------------------------------------------------
# 66. PQC Hybrid Metadata Envelope
# ---------------------------------------------------------------------------
def tag_pqc_hybrid_envelope(envelope: Dict[str, Any], kem: str = "ML-KEM-768", sig: str = "ML-DSA-65") -> Dict[str, Any]:
    out = dict(envelope)
    out["pqc_metadata"] = {"kem": kem, "sig": sig, "mode": "hybrid_ready"}
    return out


# ---------------------------------------------------------------------------
# 67 & 75. Encrypted Local Cache & Encrypted Audit Export Package
# ---------------------------------------------------------------------------
class EncryptedCache:
    def __init__(self, key: bytes) -> None:
        self._key = key
        self._data: Dict[str, Dict[str, str]] = {}

    def set(self, k: str, value: str) -> None:
        self._data[k] = encrypt_envelope(value.encode("utf-8"), self._key)

    def get(self, k: str) -> Optional[str]:
        env = self._data.get(k)
        return decrypt_envelope(env, self._key).decode("utf-8") if env else None


def package_encrypted_audit_export(events: List[Dict[str, Any]], key: bytes) -> Dict[str, str]:
    raw = json.dumps(events, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return encrypt_envelope(raw, key)


# ---------------------------------------------------------------------------
# 68. Automated Secret Expiry Alert Scanner
# ---------------------------------------------------------------------------
def find_expiring_secrets(
    metadata: List[Dict[str, Any]],
    warn_within_days: int = 14,
    now: Optional[int] = None,
) -> List[Dict[str, Any]]:
    ts = int(now if now is not None else time.time())
    threshold = ts + warn_within_days * 86400
    return [m for m in metadata if int(m.get("expires_at", 0)) <= threshold]


# ---------------------------------------------------------------------------
# 69. Secret Usage Anomaly Detector
# ---------------------------------------------------------------------------
class SecretUsageMonitor:
    def __init__(self) -> None:
        self._allowed: Dict[str, Set[Tuple[str, str]]] = {}

    def register_binding(self, secret_id: str, tool: str, source_ip: str) -> None:
        self._allowed.setdefault(secret_id, set()).add((tool, source_ip))

    def check(self, secret_id: str, tool: str, source_ip: str) -> Tuple[bool, str]:
        allowed = self._allowed.get(secret_id)
        if not allowed:
            return True, "unregistered_baseline"
        if (tool, source_ip) not in allowed:
            return False, "anomalous_secret_usage"
        return True, "ok"


# ---------------------------------------------------------------------------
# 71. TPM Boot Measurement Verifier
# ---------------------------------------------------------------------------
def verify_tpm_pcrs(measured: Dict[str, str], expected_golden: Dict[str, str]) -> Tuple[bool, List[str]]:
    mismatched = [pcr for pcr, exp in expected_golden.items() if measured.get(pcr) != exp]
    return len(mismatched) == 0, mismatched


# ---------------------------------------------------------------------------
# 72. Certificate Auto-Enrollment (ACME/EST) State Tracker
# ---------------------------------------------------------------------------
@dataclass
class ManagedCertificate:
    domain: str
    serial: str
    expires_at: int
    protocol: str = "ACME"

    def needs_renewal(self, renew_before_days: int = 30, now: Optional[int] = None) -> bool:
        ts = int(now if now is not None else time.time())
        return (self.expires_at - ts) <= renew_before_days * 86400


# ---------------------------------------------------------------------------
# 74. Secret Entropy & Vendor Token Leak Scanner
# ---------------------------------------------------------------------------
_VENDOR_PATTERNS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
    "openai_key": re.compile(r"sk-[A-Za-z0-9]{32,}"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}"),
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def scan_text_for_secrets(text: str, entropy_threshold: float = 4.2) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for name, pat in _VENDOR_PATTERNS.items():
        for match in pat.findall(text):
            findings.append({"type": name, "length": len(match), "entropy": round(shannon_entropy(match), 2)})
    for token in re.findall(r"[A-Za-z0-9+/=_-]{28,}", text):
        ent = shannon_entropy(token)
        if ent >= entropy_threshold and not any(f["length"] == len(token) for f in findings):
            findings.append({"type": "high_entropy_string", "length": len(token), "entropy": round(ent, 2)})
    return findings
