"""MCP Sentinel CLI — scan, proxy, audit, graph, eval, and ui."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from sentinel_core.audit import AuditLedger
from sentinel_core.eval_harness import run_evaluation_suite
from sentinel_core.gateway import run_stdio_proxy
from sentinel_core.graph import build_quantai_reference_graph
from sentinel_core.pinning import ManifestPinStore
from sentinel_core.scanner import scan_local_clients
from sentinel_core.server import run_server

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUITE = REPO_ROOT / "eval" / "suites" / "mcp_attacks_v1.json"


def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = Path(args.config) if args.config else None
    result = scan_local_clients(explicit_config=cfg)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    s = result["summary"]
    print("=== MCP Sentinel Scan ===")
    print(f"Configs discovered : {s['total_configs']}")
    print(f"MCP servers found  : {s['total_servers']}")
    print(
        f"Findings           : {s['total_findings']} "
        f"(CRIT={s['critical']}, HIGH={s['high']}, MED={s['medium']})"
    )
    if result["configs_scanned"]:
        print("\nConfigs:")
        for p in result["configs_scanned"]:
            print(f"  - {p}")
    if result["servers"]:
        print("\nServers:")
        for srv in result["servers"]:
            print(
                f"  - [{srv['source_client']}] {srv['server_id']} ({srv['transport']}) "
                f"cmd={srv.get('command') or srv.get('url')}"
            )
    if result["findings"]:
        print("\nFindings:")
        for f in result["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} ({f['asset']}): {f['summary']}")
            print(f"     Fix: {f['remediation']}")
    elif s["total_configs"] == 0:
        print("\nNo local Claude / Cursor / VS Code MCP configs found.")
        print("Pass --config <path/to/claude_desktop_config.json> to scan a specific file.")
    else:
        print("\nNo static security issues detected in discovered MCP configs.")
    return 1 if (args.fail_on_high and (s["critical"] > 0 or s["high"] > 0)) else 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    upstream = list(args.upstream)
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    return run_stdio_proxy(
        server_id=args.server_id,
        upstream_cmd=upstream,
        agent_id=args.agent_id,
    )


def _cmd_audit(args: argparse.Namespace) -> int:
    ledger = AuditLedger()
    if args.audit_action == "verify":
        res = ledger.verify_chain()
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.valid else 1
    events = ledger.list_events(limit=args.limit)
    print(json.dumps(events, indent=2))
    return 0


def _cmd_pins(args: argparse.Namespace) -> int:
    store = ManifestPinStore()
    if args.pins_action == "drifts":
        print(json.dumps(store.list_drifts(limit=args.limit), indent=2))
    else:
        print(json.dumps(store.list_pins(), indent=2))
    return 0


def _cmd_graph(args: argparse.Namespace) -> int:
    g = build_quantai_reference_graph()
    result = g.optimize_rbco_intervention(max_utility_budget=args.budget, lam=args.lam)
    print(json.dumps(result, indent=2))
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    suite_path = Path(args.suite) if args.suite else DEFAULT_SUITE
    res = run_evaluation_suite(suite_path)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        m = res["metrics"]
        cm = res["confusion_matrix"]
        print(f"=== MCP Sentinel RedTeam Evaluation ({res['suite']}) ===")
        print(f"Cases     : {res['total_cases']} (attacks={res['attacks']}, benign={res['benign']})")
        print(f"Matrix    : TP={cm['tp']} FP={cm['fp']} TN={cm['tn']} FN={cm['fn']}")
        print(f"Precision : {m['precision']:.4f}")
        print(f"Recall    : {m['recall']:.4f}")
        print(f"F1 Score  : {m['f1']:.4f}")
        print(f"ASR       : {m['attack_success_rate']:.4f}  (lower is better)")
        print(f"FPR       : {m['false_positive_rate']:.4f}  (lower is better)")
    if args.fail_under_f1 is not None and res["metrics"]["f1"] < args.fail_under_f1:
        print(f"FAIL: F1 {res['metrics']['f1']:.4f} < threshold {args.fail_under_f1:.4f}", file=sys.stderr)
        return 1
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    run_server(host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sentinel",
        description="MCP Sentinel — Zero-Trust Security Platform for MCP Servers & AI Agents",
    )
    sub = p.add_subparsers(dest="command", required=True)

    sp_scan = sub.add_parser("scan", help="Discover and scan Claude / Cursor / VS Code MCP configs")
    sp_scan.add_argument("--config", help="Explicit path to an MCP JSON config file")
    sp_scan.add_argument("--json", action="store_true", help="Output structured JSON")
    sp_scan.add_argument("--fail-on-high", action="store_true", help="Exit 1 if HIGH/CRITICAL found")
    sp_scan.set_defaults(func=_cmd_scan)

    sp_proxy = sub.add_parser("proxy", help="Run stdio JSON-RPC security gateway around an MCP server")
    sp_proxy.add_argument("--server-id", required=True, help="Logical ID for this MCP server")
    sp_proxy.add_argument("--agent-id", default="claude-host", help="Agent identity tag")
    sp_proxy.add_argument("upstream", nargs=argparse.REMAINDER, help="Upstream command after '--'")
    sp_proxy.set_defaults(func=_cmd_proxy)

    sp_audit = sub.add_parser("audit", help="Inspect or verify tamper-evident hash-chained audit logs")
    sp_audit.add_argument("audit_action", choices=["verify", "list"], default="verify", nargs="?")
    sp_audit.add_argument("--limit", type=int, default=25)
    sp_audit.set_defaults(func=_cmd_audit)

    sp_pins = sub.add_parser("pins", help="List pinned SHA-256 tool manifests or detected drifts")
    sp_pins.add_argument("pins_action", choices=["list", "drifts"], default="list", nargs="?")
    sp_pins.add_argument("--limit", type=int, default=50)
    sp_pins.set_defaults(func=_cmd_pins)

    sp_graph = sub.add_parser("graph", help="Run Sentinel Graph attack-path & RBCO optimizer")
    sp_graph.add_argument("--budget", type=float, default=2.0, help="Max utility loss budget")
    sp_graph.add_argument("--lam", type=float, default=0.15, help="Utility penalty lambda")
    sp_graph.set_defaults(func=_cmd_graph)

    sp_eval = sub.add_parser("eval", help="Run reproducible RedTeam adversarial benchmark suite")
    sp_eval.add_argument("--suite", help="Path to JSON evaluation suite")
    sp_eval.add_argument("--json", action="store_true")
    sp_eval.add_argument("--fail-under-f1", type=float, default=None)
    sp_eval.set_defaults(func=_cmd_eval)

    sp_ui = sub.add_parser("ui", help="Launch MCP Sentinel Obsidian Command Center UI")
    sp_ui.add_argument("--host", default="127.0.0.1")
    sp_ui.add_argument("--port", type=int, default=8420)
    sp_ui.set_defaults(func=_cmd_ui)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
