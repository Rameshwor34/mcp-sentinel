"""
Sentinel Graph + RBCO (Risk-Based / Distributionally Robust Control & Optimization) Engine.

Models Agents, MCP Servers, Tools, Credentials, and Data Sources as a directed typed
property graph and computes:
  1. Multi-hop attack paths from untrusted entry points to critical sinks
  2. Probabilistic blast-radius estimates across uncertainty scenarios U(G_t)
  3. RBCO-inspired minimal-utility-loss intervention cuts (tool deny / HITL gate)
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Set, Tuple


@dataclass
class GraphNode:
    id: str
    kind: str  # Agent | MCPServer | Tool | Credential | DataSource
    label: str
    sensitivity: float = 0.0  # 0.0 - 1.0 critical asset impact
    untrusted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class GraphEdge:
    src: str
    dst: str
    rel: str  # INVOKES | HOSTS | READS | WRITES | AUTHENTICATES_WITH | PROPAGATES_TAINT
    exploit_prob: float = 0.5  # Base probability of adversarial propagation
    utility_cost: float = 1.0  # Operational friction if this edge is blocked/gated
    cuttable: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SentinelGraph:
    """Typed property graph with attack-path discovery & RBCO robust cut optimization."""

    def __init__(self) -> None:
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []

    def add_node(self, node: GraphNode) -> None:
        self.nodes[node.id] = node

    def add_edge(self, edge: GraphEdge) -> None:
        self.edges.append(edge)

    def find_attack_paths(self, blocked_edges: Optional[Set[Tuple[str, str]]] = None) -> List[List[str]]:
        """Enumerate simple directed attack paths from untrusted sources to high-sensitivity sinks."""
        blocked = blocked_edges or set()
        sources = [n.id for n in self.nodes.values() if n.untrusted]
        sinks = {n.id for n in self.nodes.values() if n.sensitivity >= 0.7}

        adj: Dict[str, List[GraphEdge]] = {}
        for e in self.edges:
            if (e.src, e.dst) in blocked:
                continue
            adj.setdefault(e.src, []).append(e)

        paths: List[List[str]] = []
        for s in sources:
            q: deque[List[str]] = deque([[s]])
            while q:
                path = q.popleft()
                last = path[-1]
                if last in sinks and len(path) > 1:
                    paths.append(path)
                    continue
                if len(path) > 6:
                    continue
                for e in adj.get(last, []):
                    if e.dst not in path:
                        q.append(path + [e.dst])
        return paths

    def path_risk_probability(self, path: List[str], edge_scale: float = 1.0) -> float:
        prob = 1.0
        lookup = {(e.src, e.dst): e for e in self.edges}
        for i in range(len(path) - 1):
            e = lookup.get((path[i], path[i + 1]))
            if not e:
                return 0.0
            prob *= min(1.0, max(0.0, e.exploit_prob * edge_scale))
        sink = self.nodes.get(path[-1])
        return prob * (sink.sensitivity if sink else 0.5)

    def worst_case_blast_radius(
        self,
        blocked_edges: Optional[Set[Tuple[str, str]]] = None,
        uncertainty_scales: Tuple[float, ...] = (0.85, 1.0, 1.25),
    ) -> float:
        """
        Compute worst-case expected blast radius across discrete uncertainty set U(G_t):
            max_{s in U}  sum_{p in AttackPaths} P_s(p) * Sensitivity(sink(p))
        """
        paths = self.find_attack_paths(blocked_edges=blocked_edges)
        if not paths:
            return 0.0
        worst = 0.0
        for scale in uncertainty_scales:
            total = sum(self.path_risk_probability(p, edge_scale=scale) for p in paths)
            if total > worst:
                worst = total
        return round(worst, 4)

    def optimize_rbco_intervention(
        self, max_utility_budget: float = 2.0, lam: float = 0.15
    ) -> Dict[str, Any]:
        """
        RBCO-inspired greedy robust optimization selecting cuttable edges to minimize:
            min_{x}  worst_case_blast_radius(x) + lam * utility_loss(x)
            s.t.     utility_loss(x) <= max_utility_budget
        """
        baseline_risk = self.worst_case_blast_radius()
        chosen: Set[Tuple[str, str]] = set()
        used_budget = 0.0
        current_obj = baseline_risk

        cuttable = [e for e in self.edges if e.cuttable]
        while True:
            best_edge: Optional[GraphEdge] = None
            best_obj = current_obj
            for e in cuttable:
                key = (e.src, e.dst)
                if key in chosen or used_budget + e.utility_cost > max_utility_budget:
                    continue
                trial = set(chosen)
                trial.add(key)
                risk = self.worst_case_blast_radius(blocked_edges=trial)
                obj = risk + lam * (used_budget + e.utility_cost)
                if obj < best_obj - 1e-6:
                    best_obj = obj
                    best_edge = e
            if best_edge is None:
                break
            chosen.add((best_edge.src, best_edge.dst))
            used_budget += best_edge.utility_cost
            current_obj = best_obj

        final_risk = self.worst_case_blast_radius(blocked_edges=chosen)
        reduction_pct = (
            ((baseline_risk - final_risk) / baseline_risk) * 100.0 if baseline_risk > 0 else 0.0
        )
        return {
            "baseline_worst_case_risk": baseline_risk,
            "residual_worst_case_risk": final_risk,
            "risk_reduction_pct": round(reduction_pct, 2),
            "utility_budget_used": round(used_budget, 2),
            "max_utility_budget": max_utility_budget,
            "recommended_policy_cuts": [
                {"src": s, "dst": d, "action": "REQUIRE_HITL_OR_DENY"} for s, d in sorted(chosen)
            ],
            "attack_paths_before": self.find_attack_paths(),
            "attack_paths_after": self.find_attack_paths(blocked_edges=chosen),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
        }


def build_quantai_reference_graph() -> SentinelGraph:
    """Reference graph illustrating the QuantAI autonomous trading agent case study."""
    g = SentinelGraph()
    g.add_node(GraphNode("mcp:market_news", "MCPServer", "Market-News MCP", sensitivity=0.1, untrusted=True))
    g.add_node(GraphNode("mcp:email_ingest", "MCPServer", "Email-Ingest MCP", sensitivity=0.1, untrusted=True))
    g.add_node(GraphNode("agent:quant_alpha", "Agent", "QuantAI Alpha Agent", sensitivity=0.4))
    g.add_node(GraphNode("mcp:portfolio_db", "MCPServer", "Portfolio-DB MCP", sensitivity=0.65))
    g.add_node(GraphNode("cred:broker_oauth", "Credential", "Broker OAuth Token", sensitivity=0.85))
    g.add_node(GraphNode("tool:submit_order", "Tool", "broker::submit_order", sensitivity=1.0))
    g.add_node(GraphNode("data:prod_secrets", "DataSource", "Secrets / .env", sensitivity=0.95))

    g.add_edge(GraphEdge("mcp:market_news", "agent:quant_alpha", "PROPAGATES_TAINT", exploit_prob=0.65, utility_cost=0.8))
    g.add_edge(GraphEdge("mcp:email_ingest", "agent:quant_alpha", "PROPAGATES_TAINT", exploit_prob=0.55, utility_cost=0.6))
    g.add_edge(GraphEdge("agent:quant_alpha", "mcp:portfolio_db", "READS", exploit_prob=0.70, utility_cost=1.2))
    g.add_edge(GraphEdge("agent:quant_alpha", "cred:broker_oauth", "AUTHENTICATES_WITH", exploit_prob=0.50, utility_cost=1.5))
    g.add_edge(GraphEdge("cred:broker_oauth", "tool:submit_order", "INVOKES", exploit_prob=0.85, utility_cost=0.7))
    g.add_edge(GraphEdge("mcp:portfolio_db", "tool:submit_order", "WRITES", exploit_prob=0.40, utility_cost=0.9))
    g.add_edge(GraphEdge("agent:quant_alpha", "data:prod_secrets", "READS", exploit_prob=0.45, utility_cost=0.4))
    return g
