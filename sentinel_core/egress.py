"""
Network Egress Allowlist & SSRF Guard for MCP tool arguments.

Detects and blocks:
  - Cloud instance metadata endpoints (169.254.169.254, metadata.google.internal)
  - Private / loopback / link-local IP targets in URL arguments (when blocked)
  - Unauthorized external domains outside an optional allowlist
  - Non-HTTPS plaintext URLs when TLS is enforced
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}


def _extract_urls(value: Any) -> List[str]:
    urls: List[str] = []
    if isinstance(value, str):
        urls.extend(URL_RE.findall(value))
    elif isinstance(value, list):
        for item in value:
            urls.extend(_extract_urls(item))
    elif isinstance(value, dict):
        for v in value.values():
            urls.extend(_extract_urls(v))
    return urls


def check_egress_policy(
    args: Dict[str, Any],
    allowed_domains: Optional[Set[str]] = None,
    block_private_ips: bool = True,
    require_https: bool = False,
) -> Tuple[bool, List[str]]:
    """Inspect all URLs inside tool arguments against SSRF & egress controls."""
    violations: List[str] = []
    for raw_url in _extract_urls(args):
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        scheme = parsed.scheme.lower()

        if not host:
            continue

        if host in METADATA_HOSTS:
            violations.append(f"SSRF metadata endpoint blocked: {host}")
            continue

        if require_https and scheme != "https":
            violations.append(f"Plaintext HTTP URL blocked (HTTPS required): {raw_url}")

        if block_private_ips:
            if host in ("localhost",):
                violations.append(f"Loopback hostname blocked: {host}")
                continue
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                    violations.append(f"Private/link-local/loopback IP blocked: {host}")
                    continue
            except ValueError:
                pass

        if allowed_domains:
            norm_allowed = {d.lower().lstrip(".") for d in allowed_domains}
            if not any(host == d or host.endswith("." + d) for d in norm_allowed):
                violations.append(f"Egress domain not in allowlist: {host}")

    return len(violations) == 0, violations
