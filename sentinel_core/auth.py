"""
Zero-dependency OAuth 2.1 / JWT verifier with mandatory RFC 8707 Resource Indicator binding.

Implements:
  - HS256 signed short-lived capability tokens (for local brokers, gateways, and tests)
  - Strict `aud` (RFC 8707 Resource Indicator) verification to prevent token mis-redemption
  - Expiry (`exp`), not-before (`nbf`), issuer (`iss`), scope (`scope`) & revocation checks
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


@dataclass
class TokenClaims:
    sub: str  # Agent identity (e.g., agent:quant_alpha)
    aud: str  # RFC 8707 target MCP server resource URI (e.g., mcp://broker-prod)
    iss: str
    exp: int
    iat: int
    jti: str
    scopes: List[str] = field(default_factory=list)


@dataclass
class AuthResult:
    valid: bool
    reason: str
    claims: Optional[TokenClaims] = None


def mint_hs256_token(
    secret: str,
    sub: str,
    aud: str,
    scopes: Optional[List[str]] = None,
    iss: str = "https://sentinel.local",
    ttl_seconds: int = 300,
    jti: Optional[str] = None,
    now: Optional[int] = None,
) -> str:
    """Mint a short-lived HS256 capability token bound to a specific RFC 8707 audience."""
    ts = int(now if now is not None else time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": sub,
        "aud": aud,
        "iss": iss,
        "iat": ts,
        "exp": ts + int(ttl_seconds),
        "jti": jti or f"jti_{ts}_{sub}",
        "scope": " ".join(scopes or []),
    }
    h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


class OAuth2ResourceVerifier:
    """Verifies bearer tokens against an MCP server's RFC 8707 resource identifier."""

    def __init__(
        self,
        signing_secret: str,
        expected_audience: str,
        expected_issuer: str = "https://sentinel.local",
        revoked_jtis: Optional[Set[str]] = None,
        clock_skew_sec: int = 15,
    ) -> None:
        self.signing_secret = signing_secret
        self.expected_audience = expected_audience
        self.expected_issuer = expected_issuer
        self.revoked_jtis: Set[str] = set(revoked_jtis or set())
        self.clock_skew_sec = clock_skew_sec

    def revoke(self, jti: str) -> None:
        self.revoked_jtis.add(jti)

    def verify_bearer(
        self,
        token: str,
        required_scope: Optional[str] = None,
        now: Optional[int] = None,
    ) -> AuthResult:
        raw = token.strip()
        if raw.lower().startswith("bearer "):
            raw = raw[7:].strip()
        parts = raw.split(".")
        if len(parts) != 3:
            return AuthResult(False, "malformed_jwt")

        h_b64, p_b64, s_b64 = parts
        try:
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            payload: Dict[str, Any] = json.loads(_b64url_decode(p_b64).decode("utf-8"))
            provided_sig = _b64url_decode(s_b64)
        except Exception:
            return AuthResult(False, "invalid_jwt_encoding")

        if not isinstance(header, dict) or not isinstance(payload, dict):
            return AuthResult(False, "invalid_jwt_structure")
        if header.get("alg") != "HS256":
            return AuthResult(False, "unsupported_alg")

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(self.signing_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            return AuthResult(False, "invalid_signature")

        ts = int(now if now is not None else time.time())
        if not isinstance(payload.get("sub"), str) or not payload["sub"].strip():
            return AuthResult(False, "invalid_subject")
        if type(payload.get("exp")) is not int or any(type(payload.get(k, 0)) is not int for k in ("nbf", "iat")):
            return AuthResult(False, "invalid_token_dates")
        exp = payload["exp"]
        if ts > exp + self.clock_skew_sec:
            return AuthResult(False, "token_expired")

        nbf = payload.get("nbf")
        if nbf is not None and ts < int(nbf) - self.clock_skew_sec:
            return AuthResult(False, "token_not_yet_valid")

        if payload.get("iss") != self.expected_issuer:
            return AuthResult(False, "invalid_issuer")

        # Mandatory RFC 8707 audience check (blocks token mis-redemption / confused deputy)
        aud = payload.get("aud")
        aud_ok = (aud == self.expected_audience) or (
            isinstance(aud, list) and self.expected_audience in aud
        )
        if not aud_ok:
            return AuthResult(False, "rfc8707_audience_mismatch")

        jti = str(payload.get("jti", ""))
        if jti and jti in self.revoked_jtis:
            return AuthResult(False, "token_revoked")

        scopes = [s for s in str(payload.get("scope", "")).split() if s]
        if required_scope and required_scope not in scopes and "*" not in scopes:
            return AuthResult(False, f"missing_scope:{required_scope}")

        return AuthResult(
            True,
            "ok",
            TokenClaims(
                sub=str(payload.get("sub", "")),
                aud=self.expected_audience,
                iss=str(payload.get("iss", "")),
                exp=exp,
                iat=int(payload.get("iat", 0)),
                jti=jti,
                scopes=scopes,
            ),
        )


def build_rfc9728_metadata(
    resource_uri: str,
    authorization_servers: List[str],
    scopes_supported: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Generate OAuth 2.0 Protected Resource Metadata (RFC 9728) for remote MCP servers."""
    return {
        "resource": resource_uri,
        "authorization_servers": authorization_servers,
        "scopes_supported": scopes_supported or ["mcp:tools:list", "mcp:tools:call"],
        "bearer_methods_supported": ["header"],
        "resource_documentation": "https://github.com/Rameshwor34/mcp-sentinel",
    }
