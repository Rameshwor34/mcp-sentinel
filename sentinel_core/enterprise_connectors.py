"""
Real HTTP/Wire Integration Clients for External Enterprise Infrastructure.

Zero mandatory external dependencies (Python 3.12+ stdlib `urllib.request`, `ssl`, `hmac`).
Covers live wire integrations for:
  - HashiCorp Vault KV v2 & AppRole login
  - OIDC Discovery (`.well-known/openid-configuration`) & JWKS fetching (Okta, Entra ID, Keycloak, Ping)
  - SCIM 2.0 `/Users` & `/Groups` HTTP client
  - Splunk HEC, Datadog Logs v2, PagerDuty Events v2
  - Slack Block Kit & Microsoft Teams Adaptive Card webhook senders
  - ServiceNow & Jira ITSM ticket creators
  - ClickHouse HTTP JSONEachRow ingestion & query client
  - S3 Object Lock WORM upload client (with Object Lock headers & SHA-256 checksum)
  - Signed webhook dispatcher with exponential backoff retry & DLQ fallback
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .enterprise_siem_hitl import WebhookDeadLetterQueue, sign_webhook_payload


@dataclass
class HttpResult:
    ok: bool
    status: int
    body: str
    headers: Dict[str, str]
    json_data: Optional[Any] = None
    error: str = ""


def _http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    timeout: float = 10.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> HttpResult:
    req = urllib.request.Request(url, data=data, method=method.upper())
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            parsed: Optional[Any] = None
            try:
                parsed = json.loads(raw) if raw.strip() else None
            except json.JSONDecodeError:
                parsed = None
            return HttpResult(True, int(resp.status), raw, hdrs, parsed)
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return HttpResult(False, int(exc.code), err_body, {}, None, f"http_{exc.code}")
    except Exception as exc:
        return HttpResult(False, 0, "", {}, None, str(exc))


# ---------------------------------------------------------------------------
# HashiCorp Vault KV v2 Client
# ---------------------------------------------------------------------------
class VaultHttpClient:
    """Real HashiCorp Vault HTTP client supporting KV v2 read/write and AppRole login."""

    def __init__(
        self,
        addr: str,
        token: str = "",
        mount: str = "secret",
        namespace: str = "",
        ssl_context: Optional[ssl.SSLContext] = None,
        timeout: float = 10.0,
    ) -> None:
        self.addr = addr.rstrip("/")
        self.token = token
        self.mount = mount.strip("/")
        self.namespace = namespace
        self.ssl_context = ssl_context
        self.timeout = timeout

    def _headers(self) -> Dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.token:
            h["X-Vault-Token"] = self.token
        if self.namespace:
            h["X-Vault-Namespace"] = self.namespace
        return h

    def login_approle(self, role_id: str, secret_id: str) -> HttpResult:
        payload = json.dumps({"role_id": role_id, "secret_id": secret_id}).encode("utf-8")
        res = _http_request(
            f"{self.addr}/v1/auth/approle/login",
            method="POST",
            headers={"Content-Type": "application/json"},
            data=payload,
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )
        if res.ok and isinstance(res.json_data, dict):
            tok = res.json_data.get("auth", {}).get("client_token", "")
            if tok:
                self.token = str(tok)
        return res

    def read_kv2(self, path: str) -> Optional[Dict[str, Any]]:
        clean = path.strip("/")
        res = _http_request(
            f"{self.addr}/v1/{self.mount}/data/{clean}",
            method="GET",
            headers=self._headers(),
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )
        if not res.ok or not isinstance(res.json_data, dict):
            return None
        return res.json_data.get("data", {}).get("data")

    def write_kv2(self, path: str, data: Dict[str, Any]) -> HttpResult:
        clean = path.strip("/")
        payload = json.dumps({"data": data}).encode("utf-8")
        return _http_request(
            f"{self.addr}/v1/{self.mount}/data/{clean}",
            method="POST",
            headers=self._headers(),
            data=payload,
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )


# ---------------------------------------------------------------------------
# OIDC Discovery & JWKS Fetcher (Okta, Entra ID, Keycloak, PingFederate)
# ---------------------------------------------------------------------------
class OidcDiscoveryClient:
    """Fetches real OIDC metadata & JWKS documents over HTTP(S)."""

    def __init__(self, issuer: str, ssl_context: Optional[ssl.SSLContext] = None, timeout: float = 10.0) -> None:
        self.issuer = issuer.rstrip("/")
        self.ssl_context = ssl_context
        self.timeout = timeout

    def fetch_metadata(self) -> HttpResult:
        return _http_request(
            f"{self.issuer}/.well-known/openid-configuration",
            method="GET",
            headers={"Accept": "application/json"},
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )

    def fetch_jwks(self, jwks_uri: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        target = jwks_uri
        if not target:
            meta = self.fetch_metadata()
            if not meta.ok or not isinstance(meta.json_data, dict):
                raise RuntimeError(f"oidc_discovery_failed:{meta.error}")
            target = str(meta.json_data.get("jwks_uri", ""))
        if not target:
            raise RuntimeError("missing_jwks_uri")
        res = _http_request(target, method="GET", headers={"Accept": "application/json"}, timeout=self.timeout, ssl_context=self.ssl_context)
        if not res.ok or not isinstance(res.json_data, dict):
            raise RuntimeError(f"jwks_fetch_failed:{res.error}")
        keys: Dict[str, Dict[str, Any]] = {}
        for jwk in res.json_data.get("keys", []):
            kid = str(jwk.get("kid", ""))
            if kid:
                keys[kid] = jwk
        return keys


# ---------------------------------------------------------------------------
# SCIM 2.0 Provisioning HTTP Client
# ---------------------------------------------------------------------------
class ScimHttpClient:
    def __init__(self, base_url: str, bearer_token: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.timeout = timeout

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/scim+json",
            "Accept": "application/scim+json",
        }

    def list_users(self, filter_expr: str = "") -> HttpResult:
        qs = f"?filter={urllib.parse.quote(filter_expr)}" if filter_expr else ""
        return _http_request(f"{self.base_url}/Users{qs}", headers=self._headers(), timeout=self.timeout)

    def create_user(self, user_payload: Dict[str, Any]) -> HttpResult:
        return _http_request(
            f"{self.base_url}/Users",
            method="POST",
            headers=self._headers(),
            data=json.dumps(user_payload).encode("utf-8"),
            timeout=self.timeout,
        )

    def deactivate_user(self, user_id: str) -> HttpResult:
        patch = {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        }
        return _http_request(
            f"{self.base_url}/Users/{urllib.parse.quote(user_id)}",
            method="PATCH",
            headers=self._headers(),
            data=json.dumps(patch).encode("utf-8"),
            timeout=self.timeout,
        )


# ---------------------------------------------------------------------------
# SIEM / Incident Exporters (Splunk HEC, Datadog, PagerDuty)
# ---------------------------------------------------------------------------
class SplunkHecClient:
    def __init__(self, hec_url: str, token: str, timeout: float = 10.0, ssl_context: Optional[ssl.SSLContext] = None) -> None:
        self.hec_url = hec_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.ssl_context = ssl_context

    def send_event(self, payload: Dict[str, Any]) -> HttpResult:
        return _http_request(
            self.hec_url,
            method="POST",
            headers={"Authorization": f"Splunk {self.token}", "Content-Type": "application/json"},
            data=json.dumps(payload).encode("utf-8"),
            timeout=self.timeout,
            ssl_context=self.ssl_context,
        )


class DatadogLogsClient:
    def __init__(self, api_key: str, intake_url: str = "https://http-intake.logs.datadoghq.com/api/v2/logs", timeout: float = 10.0) -> None:
        self.api_key = api_key
        self.intake_url = intake_url
        self.timeout = timeout

    def send_logs(self, logs: List[Dict[str, Any]]) -> HttpResult:
        return _http_request(
            self.intake_url,
            method="POST",
            headers={"DD-API-KEY": self.api_key, "Content-Type": "application/json"},
            data=json.dumps(logs).encode("utf-8"),
            timeout=self.timeout,
        )


class PagerDutyEventsClient:
    def __init__(self, events_url: str = "https://events.pagerduty.com/v2/enqueue", timeout: float = 10.0) -> None:
        self.events_url = events_url
        self.timeout = timeout

    def trigger(self, event_payload: Dict[str, Any]) -> HttpResult:
        return _http_request(
            self.events_url,
            method="POST",
            headers={"Content-Type": "application/json"},
            data=json.dumps(event_payload).encode("utf-8"),
            timeout=self.timeout,
        )


# ---------------------------------------------------------------------------
# HITL Chat & ITSM Clients (Slack, Teams, ServiceNow, Jira)
# ---------------------------------------------------------------------------
class SlackApprovalClient:
    def __init__(self, webhook_or_api_url: str, bot_token: str = "", timeout: float = 10.0) -> None:
        self.url = webhook_or_api_url
        self.bot_token = bot_token
        self.timeout = timeout

    def post_card(self, card_payload: Dict[str, Any]) -> HttpResult:
        headers = {"Content-Type": "application/json"}
        if self.bot_token:
            headers["Authorization"] = f"Bearer {self.bot_token}"
        return _http_request(self.url, method="POST", headers=headers, data=json.dumps(card_payload).encode("utf-8"), timeout=self.timeout)


class TeamsWebhookClient:
    def __init__(self, webhook_url: str, timeout: float = 10.0) -> None:
        self.webhook_url = webhook_url
        self.timeout = timeout

    def post_card(self, adaptive_card: Dict[str, Any]) -> HttpResult:
        return _http_request(self.webhook_url, method="POST", headers={"Content-Type": "application/json"}, data=json.dumps(adaptive_card).encode("utf-8"), timeout=self.timeout)


class ServiceNowClient:
    def __init__(self, instance_url: str, username: str, password: str, timeout: float = 10.0) -> None:
        self.instance_url = instance_url.rstrip("/")
        creds = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self._auth = f"Basic {creds}"
        self.timeout = timeout

    def create_change_request(self, short_description: str, description: str, risk: str = "high") -> HttpResult:
        body = {"short_description": short_description, "description": description, "risk": risk}
        return _http_request(
            f"{self.instance_url}/api/now/table/change_request",
            method="POST",
            headers={"Authorization": self._auth, "Content-Type": "application/json", "Accept": "application/json"},
            data=json.dumps(body).encode("utf-8"),
            timeout=self.timeout,
        )


class JiraClient:
    def __init__(self, base_url: str, email: str, api_token: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        creds = base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
        self._auth = f"Basic {creds}"
        self.timeout = timeout

    def create_issue(self, project_key: str, summary: str, description: str, issue_type: str = "Task") -> HttpResult:
        body = {
            "fields": {
                "project": {"key": project_key},
                "summary": summary,
                "description": description,
                "issuetype": {"name": issue_type},
            }
        }
        return _http_request(
            f"{self.base_url}/rest/api/2/issue",
            method="POST",
            headers={"Authorization": self._auth, "Content-Type": "application/json", "Accept": "application/json"},
            data=json.dumps(body).encode("utf-8"),
            timeout=self.timeout,
        )


# ---------------------------------------------------------------------------
# ClickHouse HTTP Ingestion & S3 Object Lock WORM Sink
# ---------------------------------------------------------------------------
class ClickHouseHttpClient:
    def __init__(self, base_url: str, database: str = "mcp_sentinel", username: str = "default", password: str = "", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.database = database
        self.username = username
        self.password = password
        self.timeout = timeout

    def _headers(self) -> Dict[str, str]:
        h = {"Content-Type": "application/x-ndjson"}
        if self.username:
            h["X-ClickHouse-User"] = self.username
        if self.password:
            h["X-ClickHouse-Key"] = self.password
        return h

    def insert_json_rows(self, table: str, rows: List[Dict[str, Any]]) -> HttpResult:
        query = urllib.parse.quote(f"INSERT INTO {self.database}.{table} FORMAT JSONEachRow")
        body = "\n".join(json.dumps(r, sort_keys=True) for r in rows).encode("utf-8")
        return _http_request(f"{self.base_url}/?query={query}", method="POST", headers=self._headers(), data=body, timeout=self.timeout)

    def query_json(self, sql: str) -> HttpResult:
        query = urllib.parse.quote(f"{sql.strip().rstrip(';')} FORMAT JSON")
        return _http_request(f"{self.base_url}/?query={query}", method="GET", headers=self._headers(), timeout=self.timeout)


class S3ObjectLockSink:
    """Uploads immutable WORM audit batches using S3 Object Lock headers."""

    def __init__(self, endpoint_url: str, bucket: str, mode: str = "COMPLIANCE", timeout: float = 10.0) -> None:
        self.endpoint_url = endpoint_url.rstrip("/")
        self.bucket = bucket
        self.mode = mode
        self.timeout = timeout

    def put_immutable_object(self, key: str, payload: bytes, retain_until_iso: str, extra_headers: Optional[Dict[str, str]] = None) -> HttpResult:
        sha256_hex = hashlib.sha256(payload).hexdigest()
        md5_b64 = base64.b64encode(hashlib.md5(payload).digest()).decode("ascii")  # required by S3 Object Lock Content-MD5
        headers = {
            "Content-Type": "application/x-ndjson",
            "Content-MD5": md5_b64,
            "x-amz-content-sha256": sha256_hex,
            "x-amz-object-lock-mode": self.mode,
            "x-amz-object-lock-retain-until-date": retain_until_iso,
        }
        if extra_headers:
            headers.update(extra_headers)
        url = f"{self.endpoint_url}/{self.bucket}/{key.lstrip('/')}"
        return _http_request(url, method="PUT", headers=headers, data=payload, timeout=self.timeout)


# ---------------------------------------------------------------------------
# Signed Webhook Dispatcher with Exponential Backoff & DLQ
# ---------------------------------------------------------------------------
class SignedWebhookDispatcher:
    def __init__(
        self,
        signing_secret: bytes,
        dlq: Optional[WebhookDeadLetterQueue] = None,
        max_retries: int = 3,
        base_backoff_sec: float = 0.05,
        timeout: float = 5.0,
        transport=None,
    ) -> None:
        self.signing_secret = signing_secret
        self.dlq = dlq or WebhookDeadLetterQueue()
        self.max_retries = max_retries
        self.base_backoff_sec = base_backoff_sec
        self.transport = transport
        self.timeout = timeout

    def dispatch(self, url: str, payload: Dict[str, Any]) -> Tuple[bool, int]:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = sign_webhook_payload(raw, self.signing_secret)
        headers = {
            "Content-Type": "application/json",
            "X-MCP-Sentinel-Signature": sig,
            "X-MCP-Sentinel-Timestamp": str(int(time.time())),
        }
        last_err = ""
        attempts = 0
        for attempt in range(self.max_retries):
            attempts = attempt + 1
            res = (self.transport or _http_request)(url, method="POST", headers=headers, data=raw, timeout=self.timeout)
            if res.ok and 200 <= res.status < 300:
                return True, attempts
            last_err = res.error or f"http_{res.status}"
            if attempt + 1 < self.max_retries and self.base_backoff_sec > 0:
                time.sleep(self.base_backoff_sec * (2**attempt))
        self.dlq.push(url, payload, last_err)
        return False, attempts


# ---------------------------------------------------------------------------
# Quick AWS SigV4-style Signing Helper (for IAM/STS-backed S3/KMS endpoints)
# ---------------------------------------------------------------------------
def compute_sigv4_signature(secret_key: str, date_stamp: str, region: str, service: str, string_to_sign: str) -> str:
    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    k_signing = _hmac(k_service, "aws4_request")
    return hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
