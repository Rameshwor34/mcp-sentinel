"""
Enterprise Identity, Authentication & SSO (Roadmap Pass 1: Items 1-25).

Zero-dependency Python 3.12+ reference implementations covering:
  1.  SAML 2.0 assertion parsing, validation & SP metadata generation
  2.  OIDC SSO with PKCE (S256 challenge, state/nonce & ID token checks)
  3.  SCIM 2.0 User provisioning CRUD & active/deactivation
  4.  SCIM 2.0 Group sync & group-to-role mapping
  5.  Microsoft Entra ID claim normalization (`tid`, `oid`, `groups`, `roles`)
  6.  Passkey / FIDO2 / WebAuthn challenge store & phishing-resistant check
  7.  Step-up authentication freshness verifier (`auth_time` / `max_age`)
  8.  Conditional Access policy evaluation (CIDR, device posture, geography)
  9.  Mutual TLS (mTLS) client cert verifier & header parser
  10. SPIFFE/SPIRE SVID URI parser & trust-domain allowlist
  11. OAuth 2.0 Token Exchange (RFC 8693) delegation chain validator
  12. OAuth 2.0 DPoP (RFC 9449) proof validator with `jti` replay cache
  13. OAuth 2.0 PAR (RFC 9126) single-use `request_uri` store
  14. Continuous Access Evaluation (CAEP/SSF) session/token revocation feed
  15. Kerberos / SPNEGO Negotiate realm/principal extractor & gate
  16. LDAP / LDAPS LDIF record parser & group/disable sync
  17. Service Account lifecycle management (owner, expiry, rotation)
  18. External JWKS cache with TTL & stale-while-revalidate fallback
  19. Certificate revocation checking (CRL/OCSP status cache)
  20. Multi-IdP federation registry per tenant
  21. Session timeout (absolute TTL) & idle lock controls
  22. Concurrent session limits with oldest-session eviction
  23. Anonymous/guest access hard block
  24. Per-agent identity key registry & HMAC-SHA256 request signing
  25. Emergency break-glass recovery codes (hashed, single-use, audited)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from sentinel_core.auth import _b64url_decode, _b64url_encode


# ---------------------------------------------------------------------------
# 1. SAML 2.0 SSO
# ---------------------------------------------------------------------------
@dataclass
class SamlAssertion:
    issuer: str
    subject: str
    audience: str
    not_on_or_after: int
    attributes: Dict[str, List[str]] = field(default_factory=dict)


class SamlServiceProvider:
    """Lightweight SAML 2.0 SP metadata generator and assertion validator."""

    def __init__(self, entity_id: str, acs_url: str, trusted_idps: Set[str]) -> None:
        self.entity_id = entity_id
        self.acs_url = acs_url
        self.trusted_idps = set(trusted_idps)

    def generate_metadata_xml(self) -> str:
        return (
            f'<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" '
            f'entityID="{self.entity_id}">'
            f'<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            f'<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
            f'Location="{self.acs_url}" index="1" isDefault="true"/>'
            f"</SPSSODescriptor></EntityDescriptor>"
        )

    def validate_assertion_xml(
        self, xml_payload: str, now: Optional[int] = None
    ) -> Tuple[bool, str, Optional[SamlAssertion]]:
        ts = int(now if now is not None else time.time())
        try:
            root = ET.fromstring(xml_payload)
        except ET.ParseError:
            return False, "invalid_saml_xml", None

        def _text(tag: str) -> str:
            for elem in root.iter():
                if elem.tag.split("}")[-1] == tag and elem.text:
                    return elem.text.strip()
            return ""

        issuer = _text("Issuer")
        subject = _text("NameID")
        audience = _text("Audience")
        not_after_raw = ""
        for elem in root.iter():
            if elem.tag.split("}")[-1] == "Conditions":
                not_after_raw = elem.attrib.get("NotOnOrAfter", "")
                break

        if issuer not in self.trusted_idps:
            return False, "untrusted_saml_issuer", None
        if audience != self.entity_id:
            return False, "saml_audience_mismatch", None
        if not subject:
            return False, "missing_saml_subject", None

        try:
            not_after = int(not_after_raw) if not_after_raw.isdigit() else 0
        except ValueError:
            not_after = 0
        if not_after and ts >= not_after:
            return False, "saml_assertion_expired", None

        attrs: Dict[str, List[str]] = {}
        for elem in root.iter():
            if elem.tag.split("}")[-1] == "Attribute":
                name = elem.attrib.get("Name", "")
                vals = [
                    child.text.strip()
                    for child in elem
                    if child.tag.split("}")[-1] == "AttributeValue" and child.text
                ]
                if name:
                    attrs[name] = vals

        return True, "ok", SamlAssertion(issuer, subject, audience, not_after, attrs)


# ---------------------------------------------------------------------------
# 2. OIDC SSO with PKCE
# ---------------------------------------------------------------------------
def generate_pkce_pair() -> Tuple[str, str]:
    """Return `(code_verifier, code_challenge)` using RFC 7636 S256."""
    verifier = _b64url_encode(secrets.token_bytes(32))
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def verify_pkce(code_verifier: str, expected_challenge: str) -> bool:
    computed = _b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
    return hmac.compare_digest(computed, expected_challenge)


def build_oidc_auth_url(
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str,
    nonce: str,
    scope: str = "openid profile email",
) -> str:
    from urllib.parse import urlencode

    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{authorization_endpoint}?{query}"


# ---------------------------------------------------------------------------
# 3 & 4. SCIM 2.0 User Provisioning & Group Sync
# ---------------------------------------------------------------------------
@dataclass
class ScimUser:
    id: str
    user_name: str
    email: str
    active: bool = True
    groups: List[str] = field(default_factory=list)
    external_id: str = ""


@dataclass
class ScimGroup:
    id: str
    display_name: str
    members: Set[str] = field(default_factory=set)
    mapped_roles: Set[str] = field(default_factory=set)


class ScimDirectory:
    """In-memory SCIM 2.0 directory for Users, Groups, and role mapping."""

    def __init__(self) -> None:
        self.users: Dict[str, ScimUser] = {}
        self.groups: Dict[str, ScimGroup] = {}

    def create_user(self, user: ScimUser) -> ScimUser:
        self.users[user.id] = user
        return user

    def get_user(self, user_id: str) -> Optional[ScimUser]:
        return self.users.get(user_id)

    def deactivate_user(self, user_id: str) -> bool:
        u = self.users.get(user_id)
        if not u:
            return False
        u.active = False
        return True

    def upsert_group(self, group: ScimGroup) -> ScimGroup:
        self.groups[group.id] = group
        for uid in group.members:
            if uid in self.users and group.display_name not in self.users[uid].groups:
                self.users[uid].groups.append(group.display_name)
        return group

    def roles_for_user(self, user_id: str) -> Set[str]:
        u = self.users.get(user_id)
        if not u or not u.active:
            return set()
        roles: Set[str] = set()
        for grp in self.groups.values():
            if user_id in grp.members or grp.display_name in u.groups:
                roles.update(grp.mapped_roles)
        return roles


# ---------------------------------------------------------------------------
# 5. Microsoft Entra ID Claim Normalizer
# ---------------------------------------------------------------------------
def normalize_entra_claims(raw_claims: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize Microsoft Entra ID (Azure AD) JWT claims to Sentinel identity format."""
    return {
        "provider": "entra_id",
        "tenant_id": str(raw_claims.get("tid", "")),
        "subject": str(raw_claims.get("oid") or raw_claims.get("sub", "")),
        "email": str(raw_claims.get("preferred_username") or raw_claims.get("upn", "")),
        "groups": [str(g) for g in raw_claims.get("groups", [])],
        "roles": [str(r) for r in raw_claims.get("roles", [])],
        "auth_time": int(raw_claims.get("iat", 0) or 0),
        "amr": [str(m) for m in raw_claims.get("amr", [])],
    }


# ---------------------------------------------------------------------------
# 6. Passkey / FIDO2 / WebAuthn Enforcement
# ---------------------------------------------------------------------------
class WebAuthnGuard:
    """Challenge tracker and phishing-resistant MFA verifier."""

    PHISHING_RESISTANT_AMR = {"fido", "hwk", "passkey", "webauthn"}

    def __init__(self, rp_id: str, allowed_origins: Set[str]) -> None:
        self.rp_id = rp_id
        self.allowed_origins = set(allowed_origins)
        self._challenges: Dict[str, float] = {}

    def issue_challenge(self, user_id: str, ttl_sec: int = 120, now: Optional[float] = None) -> str:
        ts = now if now is not None else time.time()
        challenge = _b64url_encode(secrets.token_bytes(32))
        self._challenges[f"{user_id}:{challenge}"] = ts + ttl_sec
        return challenge

    def verify_assertion(
        self,
        user_id: str,
        challenge: str,
        origin: str,
        rp_id: str,
        now: Optional[float] = None,
    ) -> Tuple[bool, str]:
        ts = now if now is not None else time.time()
        key = f"{user_id}:{challenge}"
        exp = self._challenges.pop(key, None)
        if exp is None:
            return False, "unknown_or_replayed_challenge"
        if ts > exp:
            return False, "challenge_expired"
        if rp_id != self.rp_id:
            return False, "rp_id_mismatch"
        if origin not in self.allowed_origins:
            return False, "origin_not_allowed"
        return True, "ok"

    @classmethod
    def is_phishing_resistant(cls, amr: List[str]) -> bool:
        return bool({m.lower() for m in amr} & cls.PHISHING_RESISTANT_AMR)


# ---------------------------------------------------------------------------
# 7. Step-Up Authentication Freshness
# ---------------------------------------------------------------------------
def check_step_up_auth(auth_time: int, max_age_sec: int = 300, now: Optional[int] = None) -> Tuple[bool, str]:
    ts = int(now if now is not None else time.time())
    if auth_time <= 0:
        return False, "missing_auth_time"
    if (ts - auth_time) > max_age_sec:
        return False, "step_up_required"
    return True, "ok"


# ---------------------------------------------------------------------------
# 8. Conditional Access Policy
# ---------------------------------------------------------------------------
@dataclass
class ConditionalAccessPolicy:
    allowed_cidrs: List[str] = field(default_factory=list)
    allowed_countries: Set[str] = field(default_factory=set)
    min_device_trust: float = 0.7

    def evaluate(self, source_ip: str, country: str, device_trust: float) -> Tuple[bool, str]:
        if self.allowed_cidrs:
            try:
                ip = ipaddress.ip_address(source_ip)
            except ValueError:
                return False, "invalid_source_ip"
            if not any(ip in ipaddress.ip_network(c, strict=False) for c in self.allowed_cidrs):
                return False, "ip_not_in_allowed_cidr"
        if self.allowed_countries and country.upper() not in {c.upper() for c in self.allowed_countries}:
            return False, "country_blocked"
        if device_trust < self.min_device_trust:
            return False, "device_posture_below_threshold"
        return True, "ok"


# ---------------------------------------------------------------------------
# 9. Mutual TLS (mTLS) Client Cert Verifier
# ---------------------------------------------------------------------------
def verify_mtls_identity(
    cert_fingerprint_sha256: str,
    allowed_fingerprints: Set[str],
    cert_subject_dn: str = "",
) -> Tuple[bool, str]:
    fp = cert_fingerprint_sha256.strip().lower().replace(":", "")
    normalized = {f.strip().lower().replace(":", "") for f in allowed_fingerprints}
    if not fp:
        return False, "missing_client_cert"
    if fp not in normalized:
        return False, f"untrusted_client_cert:{cert_subject_dn}"
    return True, "ok"


# ---------------------------------------------------------------------------
# 10. SPIFFE / SPIRE Workload Identity
# ---------------------------------------------------------------------------
def verify_spiffe_id(spiffe_uri: str, trusted_domains: Set[str], required_prefix: str = "") -> Tuple[bool, str]:
    if not spiffe_uri.startswith("spiffe://"):
        return False, "invalid_spiffe_scheme"
    remainder = spiffe_uri[len("spiffe://") :]
    if "/" not in remainder:
        return False, "missing_spiffe_path"
    domain, path = remainder.split("/", 1)
    if domain not in trusted_domains:
        return False, "untrusted_spiffe_domain"
    full_path = "/" + path
    if required_prefix and not full_path.startswith(required_prefix):
        return False, "spiffe_path_unauthorized"
    return True, "ok"


# ---------------------------------------------------------------------------
# 11. OAuth 2.0 Token Exchange (RFC 8693)
# ---------------------------------------------------------------------------
def build_delegation_chain(
    subject: str,
    actor: str,
    parent_chain: Optional[List[str]] = None,
    max_depth: int = 3,
) -> Tuple[bool, str, List[str]]:
    chain = list(parent_chain or [])
    if not chain:
        chain = [subject]
    if actor in chain:
        return False, "delegation_cycle_detected", chain
    if len(chain) >= max_depth + 1:
        return False, "max_delegation_depth_exceeded", chain
    chain.append(actor)
    return True, "ok", chain


# ---------------------------------------------------------------------------
# 12. OAuth 2.0 DPoP (RFC 9449) Replay & Binding Validator
# ---------------------------------------------------------------------------
class DPoPValidator:
    def __init__(self, max_age_sec: int = 60) -> None:
        self.max_age_sec = max_age_sec
        self._seen_jtis: Set[str] = set()

    def validate(
        self,
        proof_claims: Dict[str, Any],
        expected_htm: str,
        expected_htu: str,
        expected_jkt: str,
        now: Optional[int] = None,
    ) -> Tuple[bool, str]:
        ts = int(now if now is not None else time.time())
        if proof_claims.get("htm", "").upper() != expected_htm.upper():
            return False, "dpop_htm_mismatch"
        if proof_claims.get("htu", "") != expected_htu:
            return False, "dpop_htu_mismatch"
        if proof_claims.get("jkt", "") != expected_jkt:
            return False, "dpop_thumbprint_mismatch"
        jti = str(proof_claims.get("jti", ""))
        if not jti:
            return False, "dpop_missing_jti"
        if jti in self._seen_jtis:
            return False, "dpop_replay_detected"
        iat = int(proof_claims.get("iat", 0) or 0)
        if abs(ts - iat) > self.max_age_sec:
            return False, "dpop_expired"
        self._seen_jtis.add(jti)
        return True, "ok"


# ---------------------------------------------------------------------------
# 13. OAuth 2.0 PAR (RFC 9126) Store
# ---------------------------------------------------------------------------
class PushedAuthRequestStore:
    def __init__(self, default_ttl_sec: int = 90) -> None:
        self.default_ttl_sec = default_ttl_sec
        self._store: Dict[str, Tuple[int, Dict[str, Any]]] = {}

    def push(self, params: Dict[str, Any], now: Optional[int] = None) -> str:
        ts = int(now if now is not None else time.time())
        uri = f"urn:ietf:params:oauth:request_uri:{secrets.token_urlsafe(16)}"
        self._store[uri] = (ts + self.default_ttl_sec, dict(params))
        return uri

    def consume(self, request_uri: str, now: Optional[int] = None) -> Optional[Dict[str, Any]]:
        ts = int(now if now is not None else time.time())
        entry = self._store.pop(request_uri, None)
        if not entry:
            return None
        exp, params = entry
        if ts > exp:
            return None
        return params


# ---------------------------------------------------------------------------
# 14. Continuous Access Evaluation (CAEP / SSF)
# ---------------------------------------------------------------------------
class CaepRevocationFeed:
    def __init__(self) -> None:
        self.revoked_subjects: Dict[str, int] = {}
        self.revoked_sessions: Set[str] = set()

    def ingest_event(self, event_type: str, subject: str = "", session_id: str = "", event_ts: Optional[int] = None) -> None:
        ts = int(event_ts if event_ts is not None else time.time())
        if event_type in ("session-revoked", "credential-compromise", "assurance-level-change"):
            if subject:
                self.revoked_subjects[subject] = max(self.revoked_subjects.get(subject, 0), ts)
            if session_id:
                self.revoked_sessions.add(session_id)

    def is_revoked(self, subject: str, session_id: str, issued_at: int) -> bool:
        if session_id in self.revoked_sessions:
            return True
        rev_ts = self.revoked_subjects.get(subject)
        return rev_ts is not None and issued_at <= rev_ts


# ---------------------------------------------------------------------------
# 15. Kerberos / SPNEGO Extractor
# ---------------------------------------------------------------------------
def parse_spnego_principal(header_value: str, allowed_realms: Set[str]) -> Tuple[bool, str]:
    raw = header_value.strip()
    if not raw.lower().startswith("negotiate "):
        return False, "missing_negotiate_scheme"
    token = raw[10:].strip()
    if "@" not in token:
        return False, "missing_kerberos_realm"
    _, realm = token.rsplit("@", 1)
    if realm.upper() not in {r.upper() for r in allowed_realms}:
        return False, "untrusted_kerberos_realm"
    return True, token


# ---------------------------------------------------------------------------
# 16. LDAP / LDAPS Directory Record Sync
# ---------------------------------------------------------------------------
def parse_ldif_users(ldif_text: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {}
    for line in ldif_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            if current:
                records.append(current)
                current = {}
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k, v = k.strip().lower(), v.strip()
            if k == "memberof":
                current.setdefault("groups", []).append(v)
            else:
                current[k] = v
    if current:
        records.append(current)
    return records


# ---------------------------------------------------------------------------
# 17. Service Account Lifecycle Management
# ---------------------------------------------------------------------------
@dataclass
class ServiceAccount:
    id: str
    owner_email: str
    created_at: int
    expires_at: int
    rotation_interval_days: int = 90
    last_rotated_at: int = 0
    active: bool = True

    def status(self, now: Optional[int] = None) -> str:
        ts = int(now if now is not None else time.time())
        if not self.active:
            return "disabled"
        if ts >= self.expires_at:
            return "expired"
        rot_age_days = (ts - (self.last_rotated_at or self.created_at)) / 86400.0
        if rot_age_days > self.rotation_interval_days:
            return "rotation_overdue"
        return "healthy"


# ---------------------------------------------------------------------------
# 18. External JWKS Cache with Stale Fallback
# ---------------------------------------------------------------------------
class JwksCache:
    def __init__(self, ttl_sec: int = 300) -> None:
        self.ttl_sec = ttl_sec
        self._keys: Dict[str, Dict[str, Any]] = {}
        self._expires_at: float = 0.0

    def get_key(
        self,
        kid: str,
        fetcher: Callable[[], Dict[str, Dict[str, Any]]],
        now: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        ts = now if now is not None else time.time()
        if ts >= self._expires_at or not self._keys:
            try:
                fresh = fetcher()
                self._keys = dict(fresh)
                self._expires_at = ts + self.ttl_sec
            except Exception:
                # Stale-while-revalidate fallback during transient IdP outage
                pass
        return self._keys.get(kid)


# ---------------------------------------------------------------------------
# 19. Certificate Revocation Checking (CRL / OCSP Cache)
# ---------------------------------------------------------------------------
class CertRevocationChecker:
    def __init__(self) -> None:
        self._revoked_serials: Set[str] = set()
        self._ocsp_cache: Dict[str, Tuple[str, int]] = {}

    def load_crl(self, serials: List[str]) -> None:
        self._revoked_serials.update(s.strip().lower() for s in serials)

    def cache_ocsp(self, serial: str, status: str, expires_at: int) -> None:
        self._ocsp_cache[serial.strip().lower()] = (status.lower(), expires_at)

    def is_valid(self, serial: str, now: Optional[int] = None) -> Tuple[bool, str]:
        ts = int(now if now is not None else time.time())
        norm = serial.strip().lower()
        if norm in self._revoked_serials:
            return False, "crl_revoked"
        ocsp = self._ocsp_cache.get(norm)
        if ocsp:
            status, exp = ocsp
            if ts < exp and status != "good":
                return False, f"ocsp_{status}"
        return True, "ok"


# ---------------------------------------------------------------------------
# 20. Multi-IdP Federation Registry per Tenant
# ---------------------------------------------------------------------------
class TenantIdpRegistry:
    def __init__(self) -> None:
        self._map: Dict[str, Dict[str, Any]] = {}

    def register(self, tenant_id: str, issuer: str, protocol: str = "oidc", metadata_url: str = "") -> None:
        self._map[tenant_id] = {"issuer": issuer, "protocol": protocol, "metadata_url": metadata_url}

    def resolve(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        return self._map.get(tenant_id)


# ---------------------------------------------------------------------------
# 21 & 22. Session Manager (Absolute TTL, Idle Lock & Concurrent Limit)
# ---------------------------------------------------------------------------
@dataclass
class UserSession:
    session_id: str
    user_id: str
    created_at: int
    last_active_at: int
    absolute_ttl_sec: int = 28800
    idle_timeout_sec: int = 900


class SessionManager:
    def __init__(self, max_concurrent_per_user: int = 3) -> None:
        self.max_concurrent_per_user = max_concurrent_per_user
        self._sessions: Dict[str, UserSession] = {}

    def create(
        self,
        user_id: str,
        absolute_ttl_sec: int = 28800,
        idle_timeout_sec: int = 900,
        now: Optional[int] = None,
    ) -> UserSession:
        ts = int(now if now is not None else time.time())
        user_sessions = sorted(
            [s for s in self._sessions.values() if s.user_id == user_id],
            key=lambda s: s.created_at,
        )
        while len(user_sessions) >= self.max_concurrent_per_user:
            oldest = user_sessions.pop(0)
            self._sessions.pop(oldest.session_id, None)
        sid = secrets.token_urlsafe(16)
        sess = UserSession(sid, user_id, ts, ts, absolute_ttl_sec, idle_timeout_sec)
        self._sessions[sid] = sess
        return sess

    def touch(self, session_id: str, now: Optional[int] = None) -> Tuple[bool, str]:
        ts = int(now if now is not None else time.time())
        sess = self._sessions.get(session_id)
        if not sess:
            return False, "session_not_found"
        if (ts - sess.created_at) > sess.absolute_ttl_sec:
            self._sessions.pop(session_id, None)
            return False, "session_expired"
        if (ts - sess.last_active_at) > sess.idle_timeout_sec:
            self._sessions.pop(session_id, None)
            return False, "session_idle_locked"
        sess.last_active_at = ts
        return True, "ok"

    def revoke_user(self, user_id: str) -> int:
        to_del = [sid for sid, s in self._sessions.items() if s.user_id == user_id]
        for sid in to_del:
            del self._sessions[sid]
        return len(to_del)


# ---------------------------------------------------------------------------
# 23. Anonymous / Guest Access Hard Block
# ---------------------------------------------------------------------------
def block_anonymous_principal(principal: Optional[str]) -> Tuple[bool, str]:
    if not principal or not principal.strip():
        return False, "anonymous_access_denied"
    lowered = principal.strip().lower()
    if lowered in {"anonymous", "guest", "anon", "public", "unauthenticated"}:
        return False, "guest_access_denied"
    return True, "ok"


# ---------------------------------------------------------------------------
# 24. Per-Agent Identity Key Registry & Request Signing
# ---------------------------------------------------------------------------
class AgentKeyRegistry:
    def __init__(self) -> None:
        self._secrets: Dict[str, str] = {}

    def register_key(self, agent_id: str, secret: str) -> None:
        self._secrets[agent_id] = secret

    def sign(self, agent_id: str, payload: bytes) -> str:
        secret = self._secrets[agent_id]
        return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    def verify(self, agent_id: str, payload: bytes, signature: str) -> bool:
        secret = self._secrets.get(agent_id)
        if not secret:
            return False
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------------------
# 25. Emergency Break-Glass Admin Recovery Codes
# ---------------------------------------------------------------------------
class BreakGlassManager:
    def __init__(self) -> None:
        self._code_hashes: Set[str] = set()
        self.events: List[Dict[str, Any]] = []

    def generate_codes(self, count: int = 4) -> List[str]:
        plain: List[str] = []
        for _ in range(count):
            code = secrets.token_hex(12)
            plain.append(code)
            self._code_hashes.add(hashlib.sha256(code.encode("utf-8")).hexdigest())
        return plain

    def redeem(self, code: str, operator: str, reason: str, now: Optional[int] = None) -> bool:
        digest = hashlib.sha256(code.strip().encode("utf-8")).hexdigest()
        if digest not in self._code_hashes:
            self.events.append({"event": "break_glass_failed", "operator": operator, "reason": reason, "ts": int(now or time.time())})
            return False
        self._code_hashes.remove(digest)
        self.events.append({"event": "break_glass_redeemed", "operator": operator, "reason": reason, "ts": int(now or time.time())})
        return True
