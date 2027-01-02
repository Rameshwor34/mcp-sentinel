"""Budgeted offline planning on SentinelGraph. No policy deployment."""

from collections import defaultdict
from graphlib import TopologicalSorter
from itertools import combinations
import json
import math
from pathlib import Path
import time

from .graph import GraphEdge, GraphNode, SentinelGraph, build_quantai_reference_graph


def example():
    return dict(
        graph=build_quantai_reference_graph().to_dict(),
        budgets=[0, 0.5, 1, 1.5, 2],
        scenarios={
            "standard": {},
            "continuity": {"penalty": 0.3, "weights": {"report": 2}},
        },
        workflows=[
            {
                "id": "report",
                "path": ["agent:quant_alpha", "mcp:portfolio_db"],
                "weight": 0.25,
            },
            {
                "id": "necessary",
                "path": ["cred:broker_oauth", "tool:submit_order"],
                "protected": True,
            },
        ],
        target=0.1,
        timeout_ms=3000,
        manual=[["agent:quant_alpha", "mcp:portfolio_db"]],
    )


def edges(nodes):
    return set(zip(nodes, nodes[1:]))


def number(x):
    if type(x) not in (int, float) or not math.isfinite(x) or x < 0:
        raise ValueError("nonnegative number expected")
    return x


def solve(data, previous=None):
    start = time.monotonic()
    deadline = start + number(data.get("timeout_ms", 5000)) / 1000
    graph = SentinelGraph()
    for node in data["graph"]["nodes"]:
        if node["id"] in graph.nodes or number(node.get("sensitivity", 0)) > 1:
            raise ValueError("invalid node")
        graph.add_node(GraphNode(**node))
    costs = {}
    candidates = set()
    adjacency = defaultdict(list)
    for raw in data["graph"]["edges"]:
        edge = GraphEdge(**raw)
        key = (edge.src, edge.dst)
        if (
            key in costs
            or set(key) - graph.nodes.keys()
            or number(edge.exploit_prob) > 1
        ):
            raise ValueError("invalid edge")
        costs[key] = number(edge.utility_cost)
        if edge.cuttable:
            candidates.add(key)
        graph.add_edge(edge)
        adjacency[edge.src].append(edge.dst)
    flows = {}
    for f in data.get("workflows", []):
        path = edges(f["path"])
        if not path or path - costs.keys() or f["id"] in flows:
            raise ValueError("invalid workflow")
        flows[f["id"]] = path
        if f.get("protected"):
            candidates.difference_update(path)
    required = [f["id"] for f in data.get("workflows", []) if f.get("protected")]
    budgets = sorted(set(number(b) for b in data["budgets"]))
    if not budgets:
        raise ValueError("no budgets")
    dependencies = {cut: set() for cut in candidates}
    for item in data.get("dependencies", []):
        cut, pre = tuple(item["cut"]), tuple(item["requires"])
        if pre not in candidates or cut not in candidates:
            raise ValueError("ineligible prerequisite")
        dependencies[cut].add(pre)
    order = list(
        TopologicalSorter(
            {k: sorted(dependencies[k]) for k in sorted(candidates)}
        ).static_order()
    )
    result = dict(
        partial=False,
        plans={},
        protected=required,
        eligible=sorted(candidates),
        workflows=data.get("workflows", []),
    )
    routes = []

    def check():
        if time.monotonic() >= deadline:
            raise TimeoutError

    def traverse(path):
        check()
        tail = path[-1]
        if len(path) > 1 and graph.nodes[tail].sensitivity >= 0.7:
            routes.append((path, edges(path), graph.path_risk_probability(path, 1.25)))
            return
        if len(path) <= 6:
            for dst in adjacency[tail]:
                if dst not in path:
                    traverse(path + [dst])

    def risk(cuts):
        total = 0
        for _, links, impact in routes:
            check()
            if not links & cuts:
                total += impact
        return round(total, 4)

    def scenario(config, budget):
        penalty = number(config.get("penalty", 0.15))
        weights = {
            f["id"]: number(config.get("weights", {}).get(f["id"], f.get("weight", 0)))
            for f in data.get("workflows", [])
        }

        def utility(cuts):
            broken = {k: weights[k] for k, path in flows.items() if path & cuts}
            return round(sum(costs[c] for c in cuts) + sum(broken.values()), 6), broken

        chosen = set()
        trace = []
        current = risk(chosen)
        while True:
            trials = []
            for cut in order:
                check()
                if cut in chosen or not dependencies[cut] <= chosen:
                    continue
                proposed = chosen | {cut}
                loss, _ = utility(proposed)
                if loss > budget:
                    continue
                remaining = risk(proposed)
                score = round(remaining + loss * penalty, 8)
                if score < current:
                    trials.append((score, cut, remaining, loss))
            if not trials:
                break
            trials.sort()
            current, cut, remaining, loss = trials[0]
            trace.append(
                dict(
                    cut=cut,
                    objective=current,
                    loss=loss,
                    risk=remaining,
                    reduction=round(risk(chosen) - remaining, 4),
                    ties=[t[1] for t in trials[1:] if t[0] == current],
                )
            )
            chosen.add(cut)
        remaining = risk(chosen)
        loss, broken = utility(chosen)
        return dict(
            budget=budget,
            cuts=[c for c in order if c in chosen],
            residual=remaining,
            utility=loss,
            workflows_lost=broken,
            acceptance={k: not bool(flows[k] & chosen) for k in required},
            redundant=[c for c in sorted(chosen) if risk(chosen - {c}) == remaining],
            remaining_paths=[p for p, links, _ in routes if not links & chosen],
            trace=trace,
            meets_goal=remaining <= data.get("target", 0),
        )

    try:
        for node in graph.nodes.values():
            if node.untrusted:
                traverse([node.id])
        result["baseline"] = risk(set())
        floor = risk(candidates)
        result["minimum_without_budget"] = floor
        result["constraint_conflict"] = floor > data.get("target", 0)
        manual = {tuple(c) for c in data.get("manual", [])}
        if manual - costs.keys():
            raise ValueError("unknown manual cut")
        result["manual"] = dict(
            residual=risk(manual),
            ineligible=sorted(manual - candidates),
            interrupted=sorted(k for k, p in flows.items() if p & manual),
        )
        for name, config in data.get("scenarios", {"standard": {}}).items():
            state = dict(curve=[], sensitivity={})
            result["plans"][name] = state
            for budget in budgets:
                state["curve"].append(scenario(config, budget))
            last = set(state["curve"][-1]["cuts"])
            for factor in (0.95, 1.05):
                weights = {
                    f["id"]: config.get("weights", {}).get(f["id"], f.get("weight", 0))
                    * factor
                    for f in data.get("workflows", [])
                }
                alternative = scenario(dict(config, weights=weights), budgets[-1])
                state["sensitivity"][str(factor)] = sorted(
                    last ^ set(alternative["cuts"])
                )
            if previous and previous.get("plans", {}).get(name, {}).get("curve"):
                old = {tuple(c) for c in previous["plans"][name]["curve"][-1]["cuts"]}
                state["changed_cuts"] = sorted(old ^ last)
        result["comparisons"] = []
        for a, b in combinations(result["plans"], 2):
            x, y = (set(result["plans"][n]["curve"][-1]["cuts"]) for n in (a, b))
            result["comparisons"].append(
                dict(pair=[a, b], shared=sorted(x & y), different=sorted(x ^ y))
            )
    except TimeoutError:
        result["partial"] = True
    result["elapsed_ms"] = round((time.monotonic() - start) * 1000, 3)
    return result


def render(data, report):
    template = Path(__file__).with_name("planner.html").read_text(encoding="utf8")
    payload = json.dumps(
        dict(graph=data["graph"], result=report), allow_nan=False
    ).replace("<", "\\u003c")
    return template.replace("__PAYLOAD__", payload)
