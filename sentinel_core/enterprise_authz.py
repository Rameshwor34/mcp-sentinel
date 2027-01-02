"""
Enterprise Authorization, RBAC, ABAC & Access Governance (Roadmap Pass 1: Items 26-50).

Zero-dependency Python 3.12+ implementations covering:
  26. Fine-grained control-plane RBAC built-in roles
  27. Custom role builder
  28. ABAC attribute predicate evaluator
  29. Time-windowed tool access policies
  30. Just-in-Time (JIT) privileged elevation grants
  31. Dual-control / four-eyes approval tracker
  32. Segregation of Duties (SoD) conflict detector
  33. Per-business-unit resource scoping
  34. Delegated administration with bounded grant sets
  35. Hierarchical policy inheritance (tighten-only)
  36. Tool-level parameter constraints
  37. Rate-limited privilege escalation requests
  38. Dynamic risk-score authorization gates
  39. Quarterly access certification campaigns
  40. Stale entitlement auto-revocation
  41. On-Behalf-Of (OBO) scope downscoping
  42. Read-only vs. mutating tool classification
  43. Emergency global read-only mode
  44. Environment-aware authorization (`dev`, `staging`, `prod`)
  45. Least-privilege policy recommendations
  46. Entitlement diffing across environments
  47. Agent-to-agent delegation hop caps
  48. Explicit deny override semantics
  49. Resource ownership metadata registry
  50. Automated offboarding entitlement cleanup
"""

from __future__ import annotations

import math
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# 26 & 27. Fine-Grained Control-Plane RBAC + Custom Role Builder
# ---------------------------------------------------------------------------
DEFAULT_ROLES: Dict[str, Set[str]] = {
    "soc_analyst": {"audit:read", "alerts:read", "graph:read"},
    "policy_author": {"policy:read", "policy:write", "audit:read"},
    "hitl_approver": {"hitl:read", "hitl:approve", "audit:read"},
    "auditor": {"audit:read", "governance:read", "reports:export"},
    "platform_admin": {
        "audit:read",
        "alerts:read",
        "graph:read",
        "policy:read",
        "policy:write",
        "hitl:read",
        "hitl:approve",
        "governance:read",
        "reports:export",
        "killswitch:execute",
        "roles:manage",
    },
}


class RbacEngine:
    def __init__(self) -> None:
        self.roles: Dict[str, Set[str]] = {k: set(v) for k, v in DEFAULT_ROLES.items()}
        self.user_roles: Dict[str, Set[str]] = defaultdict(set)

    def define_role(self, role_name: str, permissions: Set[str]) -> None:
        self.roles[role_name] = set(permissions)

    def assign_role(self, user_id: str, role_name: str) -> None:
        if role_name not in self.roles:
            raise KeyError(f"Unknown role: {role_name}")
        self.user_roles[user_id].add(role_name)

    def permissions_for(self, user_id: str) -> Set[str]:
        perms: Set[str] = set()
        for r in self.user_roles.get(user_id, set()):
            perms.update(self.roles.get(r, set()))
        return perms

    def has_permission(self, user_id: str, permission: str) -> bool:
        return permission in self.permissions_for(user_id)

    def revoke_all(self, user_id: str) -> int:
        roles = self.user_roles.pop(user_id, set())
        return len(roles)


# ---------------------------------------------------------------------------
# 28. ABAC Evaluator
# ---------------------------------------------------------------------------
def evaluate_abac(subject_attrs: Dict[str, Any], required: Dict[str, Any]) -> Tuple[bool, str]:
    for key, expected in required.items():
        actual = subject_attrs.get(key)
        if isinstance(expected, (set, list, tuple)):
            if actual not in expected:
                return False, f"abac_mismatch:{key}"
        elif isinstance(expected, dict) and "min" in expected:
            if actual is None or float(actual) < float(expected["min"]):
                return False, f"abac_below_min:{key}"
        elif actual != expected:
            return False, f"abac_mismatch:{key}"
    return True, "ok"


# ---------------------------------------------------------------------------
# 29. Time-Windowed Tool Access
# ---------------------------------------------------------------------------
def is_within_access_window(
    start_hour_utc: int,
    end_hour_utc: int,
    allowed_weekdays: Optional[Set[int]] = None,
    now_ts: Optional[int] = None,
) -> bool:
    dt = datetime.fromtimestamp(now_ts if now_ts is not None else time.time(), tz=timezone.utc)
    if allowed_weekdays is not None and dt.weekday() not in allowed_weekdays:
        return False
    if start_hour_utc <= end_hour_utc:
        return start_hour_utc <= dt.hour < end_hour_utc
    # Overnight window
    return dt.hour >= start_hour_utc or dt.hour < end_hour_utc


# ---------------------------------------------------------------------------
# 30. Just-in-Time (JIT) Privileged Elevation
# ---------------------------------------------------------------------------
@dataclass
class JitGrant:
    grant_id: str
    principal: str
    tool: str
    expires_at: int
    reason: str
    active: bool = True


class JitElevationManager:
    def __init__(self) -> None:
        self._grants: Dict[str, JitGrant] = {}

    def grant(
        self,
        grant_id: str,
        principal: str,
        tool: str,
        ttl_sec: int,
        reason: str,
        now: Optional[int] = None,
    ) -> JitGrant:
        ts = int(now if now is not None else time.time())
        g = JitGrant(grant_id, principal, tool, ts + ttl_sec, reason, True)
        self._grants[grant_id] = g
        return g

    def has_active_grant(self, principal: str, tool: str, now: Optional[int] = None) -> bool:
        ts = int(now if now is not None else time.time())
        return any(
            g.active and g.principal == principal and g.tool == tool and ts < g.expires_at
            for g in self._grants.values()
        )

    def revoke_principal(self, principal: str) -> int:
        count = 0
        for g in self._grants.values():
            if g.principal == principal and g.active:
                g.active = False
                count += 1
        return count


# ---------------------------------------------------------------------------
# 31. Dual-Control / Four-Eyes Approval
# ---------------------------------------------------------------------------
@dataclass
class DualControlRequest:
    request_id: str
    requester: str
    action: str
    approvers: Set[str] = field(default_factory=set)
    required_approvals: int = 2

    def approve(self, approver: str) -> Tuple[bool, str]:
        if approver == self.requester:
            return False, "self_approval_forbidden"
        self.approvers.add(approver)
        if len(self.approvers) >= self.required_approvals:
            return True, "approved"
        return False, f"pending:{len(self.approvers)}/{self.required_approvals}"


# ---------------------------------------------------------------------------
# 32. Segregation of Duties (SoD) Conflict Detector
# ---------------------------------------------------------------------------
def detect_sod_conflicts(
    permissions: Set[str],
    toxic_pairs: Optional[List[Tuple[str, str]]] = None,
) -> List[Tuple[str, str]]:
    pairs = toxic_pairs or [
        ("policy:write", "hitl:approve"),
        ("policy:write", "audit:delete"),
        ("roles:manage", "audit:delete"),
    ]
    return [(a, b) for a, b in pairs if a in permissions and b in permissions]


# ---------------------------------------------------------------------------
# 33 & 34. Per-BU Resource Scoping & Delegated Administration
# ---------------------------------------------------------------------------
def is_in_bu_scope(admin_scope: str, resource_scope: str) -> bool:
    """Hierarchical scope matcher (e.g. `corp/finance` covers `corp/finance/quant`)."""
    a = admin_scope.strip("/")
    r = resource_scope.strip("/")
    return r == a or r.startswith(a + "/")


def can_delegate_permissions(delegator_perms: Set[str], requested_perms: Set[str]) -> bool:
    return requested_perms.issubset(delegator_perms)


# ---------------------------------------------------------------------------
# 35. Hierarchical Policy Inheritance (Tighten-Only)
# ---------------------------------------------------------------------------
_DECISION_SEVERITY = {"ALLOW": 0, "REQUIRE_HITL": 1, "DENY": 2}


def combine_inherited_decisions(corporate_decision: str, unit_decision: str) -> str:
    """Child units may tighten corporate baseline decisions, never weaken them."""
    if _DECISION_SEVERITY.get(unit_decision, 2) >= _DECISION_SEVERITY.get(corporate_decision, 2):
        return unit_decision
    return corporate_decision


# ---------------------------------------------------------------------------
# 36. Tool-Level Parameter Constraints
# ---------------------------------------------------------------------------
def validate_parameter_constraints(args: Dict[str, Any], constraints: Dict[str, Dict[str, Any]]) -> Tuple[bool, str]:
    for key, rule in constraints.items():
        if rule.get("required") and key not in args:
            return False, f"missing_required_param:{key}"
        if key not in args:
            continue
        val = args[key]
        if "max" in rule or "min" in rule:
            if type(val) is not int and not (type(val) is float and math.isfinite(val)):
                return False, f"param_not_numeric:{key}"
            if "max" in rule and val > rule["max"]:
                return False, f"param_exceeds_max:{key}"
            if "min" in rule and val < rule["min"]:
                return False, f"param_below_min:{key}"
        if "enum" in rule and not any(
            type(val) is type(choice) and val == choice for choice in rule["enum"]
        ):
            return False, f"param_not_in_enum:{key}"
        if "regex" in rule and (not isinstance(val, str) or not re.search(rule["regex"], val)):
            return False, f"param_regex_mismatch:{key}"
    return True, "ok"


# ---------------------------------------------------------------------------
# 37. Rate-Limited Privilege Escalation
# ---------------------------------------------------------------------------
class EscalationRateLimiter:
    def __init__(self, max_requests: int = 5, window_sec: int = 3600) -> None:
        self.max_requests = max_requests
        self.window_sec = window_sec
        self._hits: Dict[str, List[int]] = defaultdict(list)

    def allow(self, agent_id: str, now: Optional[int] = None) -> bool:
        ts = int(now if now is not None else time.time())
        cutoff = ts - self.window_sec
        recent = [t for t in self._hits[agent_id] if t > cutoff]
        if len(recent) >= self.max_requests:
            self._hits[agent_id] = recent
            return False
        recent.append(ts)
        self._hits[agent_id] = recent
        return True


# ---------------------------------------------------------------------------
# 38. Dynamic Risk-Score Authorization Gates
# ---------------------------------------------------------------------------
def apply_risk_gate(base_decision: str, risk_score: float) -> str:
    if risk_score >= 0.85:
        return "DENY"
    if risk_score >= 0.55 and base_decision == "ALLOW":
        return "REQUIRE_HITL"
    return base_decision


# ---------------------------------------------------------------------------
# 39 & 40. Access Certification Campaigns & Stale Entitlement Revocation
# ---------------------------------------------------------------------------
@dataclass
class Entitlement:
    principal: str
    tool: str
    granted_at: int
    last_used_at: int
    certified: bool = False


def find_stale_entitlements(
    entitlements: List[Entitlement], max_idle_days: int = 90, now: Optional[int] = None
) -> List[Entitlement]:
    ts = int(now if now is not None else time.time())
    cutoff = ts - max_idle_days * 86400
    return [e for e in entitlements if (e.last_used_at or e.granted_at) < cutoff]


class AccessCertificationCampaign:
    def __init__(self, campaign_id: str, entitlements: List[Entitlement]) -> None:
        self.campaign_id = campaign_id
        self.items = list(entitlements)

    def certify(self, principal: str, tool: str, approved: bool) -> None:
        for item in self.items:
            if item.principal == principal and item.tool == tool:
                item.certified = approved

    def pending_count(self) -> int:
        return sum(1 for item in self.items if not item.certified)


# ---------------------------------------------------------------------------
# 41. On-Behalf-Of (OBO) Scope Downscoping
# ---------------------------------------------------------------------------
def downscope_obo(user_scopes: Set[str], agent_scopes: Set[str]) -> Set[str]:
    return set(user_scopes) & set(agent_scopes)


# ---------------------------------------------------------------------------
# 42 & 43. Tool Classification & Emergency Global Read-Only Mode
# ---------------------------------------------------------------------------
_MUTATING_VERBS = ("delete", "drop", "write", "update", "create", "transfer", "execute", "send", "deploy", "refund")


def classify_tool_mutability(tool_name: str, explicit_map: Optional[Dict[str, str]] = None) -> str:
    if explicit_map and tool_name in explicit_map:
        return explicit_map[tool_name]
    lowered = tool_name.lower()
    if any(v in lowered for v in _MUTATING_VERBS):
        return "mutating"
    return "read_only"


class EmergencyReadOnlySwitch:
    def __init__(self) -> None:
        self.enabled: bool = False
        self.reason: str = ""

    def engage(self, reason: str) -> None:
        self.enabled = True
        self.reason = reason

    def release(self) -> None:
        self.enabled = False
        self.reason = ""

    def check(self, tool_name: str) -> Tuple[bool, str]:
        if self.enabled and classify_tool_mutability(tool_name) == "mutating":
            return False, f"global_read_only:{self.reason}"
        return True, "ok"


# ---------------------------------------------------------------------------
# 44. Environment-Aware Authorization
# ---------------------------------------------------------------------------
def evaluate_for_environment(environment: str, mutability: str, base_decision: str) -> str:
    env = environment.lower()
    if env == "prod" and mutability == "mutating" and base_decision == "ALLOW":
        return "REQUIRE_HITL"
    return base_decision


# ---------------------------------------------------------------------------
# 45. Least-Privilege Recommendations
# ---------------------------------------------------------------------------
def recommend_least_privilege(granted_tools: Set[str], observed_tools: Set[str]) -> Dict[str, List[str]]:
    return {
        "keep": sorted(granted_tools & observed_tools),
        "revoke_unused": sorted(granted_tools - observed_tools),
    }


# ---------------------------------------------------------------------------
# 46. Entitlement Diffing Across Environments
# ---------------------------------------------------------------------------
def diff_entitlements(staging: Dict[str, Set[str]], prod: Dict[str, Set[str]]) -> Dict[str, Dict[str, List[str]]]:
    all_principals = set(staging) | set(prod)
    diff: Dict[str, Dict[str, List[str]]] = {}
    for p in sorted(all_principals):
        s_set = staging.get(p, set())
        p_set = prod.get(p, set())
        if s_set != p_set:
            diff[p] = {
                "only_in_staging": sorted(s_set - p_set),
                "only_in_prod": sorted(p_set - s_set),
            }
    return diff


# ---------------------------------------------------------------------------
# 47. Agent-to-Agent Delegation Hop Caps
# ---------------------------------------------------------------------------
def check_delegation_hops(hop_count: int, max_hops: int = 3) -> Tuple[bool, str]:
    if hop_count > max_hops:
        return False, "delegation_hop_cap_exceeded"
    return True, "ok"


# ---------------------------------------------------------------------------
# 48. Explicit Deny Override Semantics
# ---------------------------------------------------------------------------
def resolve_explicit_deny(decisions: List[str]) -> str:
    if "DENY" in decisions:
        return "DENY"
    if "REQUIRE_HITL" in decisions:
        return "REQUIRE_HITL"
    return "ALLOW" if "ALLOW" in decisions else "DENY"


# ---------------------------------------------------------------------------
# 49. Resource Ownership Metadata Registry
# ---------------------------------------------------------------------------
@dataclass
class ResourceOwnership:
    resource_id: str
    owner_email: str
    team: str
    cost_center: str


class OwnershipRegistry:
    def __init__(self) -> None:
        self._owners: Dict[str, ResourceOwnership] = {}

    def register(self, ownership: ResourceOwnership) -> None:
        self._owners[ownership.resource_id] = ownership

    def get(self, resource_id: str) -> Optional[ResourceOwnership]:
        return self._owners.get(resource_id)


# ---------------------------------------------------------------------------
# 50. Automated Offboarding Entitlement Cleanup
# ---------------------------------------------------------------------------
def offboard_user(
    user_id: str,
    rbac: RbacEngine,
    jit: JitElevationManager,
    session_mgr: Any = None,
    scim_dir: Any = None,
) -> Dict[str, Any]:
    roles_revoked = rbac.revoke_all(user_id)
    jit_revoked = jit.revoke_principal(user_id)
    sessions_revoked = session_mgr.revoke_user(user_id) if session_mgr is not None else 0
    scim_deactivated = scim_dir.deactivate_user(user_id) if scim_dir is not None else False
    return {
        "user_id": user_id,
        "roles_revoked": roles_revoked,
        "jit_revoked": jit_revoked,
        "sessions_revoked": sessions_revoked,
        "scim_deactivated": scim_deactivated,
    }
