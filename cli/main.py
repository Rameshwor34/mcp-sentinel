"""MCP Sentinel CLI — scan, proxy, audit, graph, eval, and ui."""

from __future__ import annotations

import argparse
from cli import console
import json
import sys
from pathlib import Path
from typing import List, Optional

from sentinel_core.adaptive_redteam import run_adaptive_robustness_eval
from sentinel_core.audit import AuditLedger
from sentinel_core.dlp import load_profile
from sentinel_core.bundle_signing import sign_policy_bundle, verify_policy_bundle
from sentinel_core.enterprise_ai_sandbox import inspect_ai_payload
from sentinel_core.enterprise_audit_compliance import generate_compliance_crosswalk
from sentinel_core.enterprise_crypto import check_fips_algorithm
from sentinel_core.enterprise_fleet_cloud import wrap_mcp_server_config
from sentinel_core.enterprise_supply_threat import build_mcp_lockfile
from sentinel_core.enterprise_ui_commercial import collect_redacted_support_bundle
from sentinel_core.eval_harness import run_evaluation_suite
from sentinel_core.gateway import run_stdio_proxy
from sentinel_core.governance import ApprovalQueue, generate_evidence_bundle, render_evidence_markdown
from sentinel_core.graph import build_quantai_reference_graph
from sentinel_core.http_gateway import run_http_gateway
from sentinel_core.mcp_probe import probe_stdio_server
from sentinel_core.otel import export_events_otlp_json
from sentinel_core.pinning import ManifestPinStore
from sentinel_core.policy import PolicyConfig, PolicyEngine
from sentinel_core.policy_compiler import compile_rbco_to_rego
from sentinel_core.replay import replay_events_under_policy
from sentinel_core.scanner import scan_local_clients
from sentinel_core.server import DEFAULT_SUITE, run_server
from sentinel_core.supply_chain import generate_sbom



def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = Path(args.config) if args.config else None
    if args.config == "-":
        import tempfile
        from sentinel_core.export_mask import clean
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/"stdin.json"
            source.write_text(sys.stdin.read(),encoding="utf8")
            result=scan_local_clients(explicit_config=source)
            result["configs_scanned"]=["stdin"]
            for server in result["servers"]:
                server["config_path"]="stdin"
                server["args"]=["[masked]"]*len(server.get("args",[]))
                server["env"]={k:"[masked]" for k in server.get("env",{})}
            for f in result["findings"]:
                f["evidence"]="[masked]"
                f["asset"]=f["asset"].replace(str(source),"stdin")
            result=clean(result)[0]
    else:
        result = scan_local_clients(explicit_config=cfg)
    if args.json:
        print(json.dumps(result, indent=2))
        return int(bool(args.fail_on_high and (result["summary"]["critical"] or result["summary"]["high"])))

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


def _proxy_policy(args):
    from sentinel_core.policy import load_policy, ReloadingPolicy
    if args.reload_policy and not args.policy_file:
        raise ValueError("--reload-policy requires --policy-file")
    loader = load_policy
    if args.policy_manifest or args.policy_public_key:
        from sentinel_core.signed_policy import VerifiedLoader
        if not (args.policy_file and args.policy_manifest and args.policy_public_key):
            raise ValueError("Incomplete signed policy settings")
        loader = VerifiedLoader(args.policy_manifest, args.policy_public_key)
    if args.policy_file:
        return ReloadingPolicy(args.policy_file,loader) if args.reload_policy else loader(args.policy_file)
    return None


def _cmd_proxy(args: argparse.Namespace) -> int:
    import os
    child_env = None
    if args.clean_env:
        names = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL"}
        child_env = {k:v for k,v in os.environ.items() if k in names}
        for name in args.pass_env:
            if not name or name not in os.environ:
                print("Required child variable missing", file=sys.stderr)
                return 2
            child_env[name] = os.environ[name]
    elif args.pass_env:
        print("--pass-env requires --clean-env", file=sys.stderr)
        return 2
    try:
        policy = _proxy_policy(args)
        redactor = load_profile(args.dlp_profile)
    except (OSError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        print(f"Invalid proxy policy or DLP profile ({type(exc).__name__})", file=sys.stderr)
        return 2
    upstream = list(args.upstream)
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    guard = None
    if args.launch_record or args.launch_public_key:
        from sentinel_core.launch import LaunchGuard
        try:
            if not args.launch_record or not args.launch_public_key:
                raise ValueError("Missing launch settings")
            guard = LaunchGuard(args.launch_record, args.launch_public_key)
        except (ValueError, OSError, TypeError):
            print("Provide a launch record and trusted Ed25519 public key with the signing extra.", file=sys.stderr)
            return 2
    if args.preflight or args.lifecycle:
        from sentinel_core import supervisor
        if args.preflight:
            check = supervisor.preflight(upstream, child_env)
            if guard:
                check["launch_approved"] = guard.check(args.server_id, upstream)
            print(json.dumps(check, indent=2))
            return 0 if check["executable"] and check["cwd"] and check.get("launch_approved", True) else 2
        try:
            settings = json.loads(args.supervision.read_text(encoding="utf-8-sig")) if args.supervision else {}
            with args.lifecycle.open("x", encoding="utf8") as report:
                return supervisor.run(args.server_id,args.agent_id,upstream,settings,report,args.control,launch_guard=guard,policy=policy,child_env=child_env,metadata_only=args.metadata_only,protocol_version=args.protocol_version,redactor=redactor)
        except (OSError,TypeError,ValueError,AttributeError) as err:
            print(f"Cannot supervise gateway ({type(err).__name__})",file=sys.stderr)
            return 2
    if args.control or args.supervision:
        print("Specify --lifecycle for supervised mode",file=sys.stderr)
        return 2
    return run_stdio_proxy(
        server_id=args.server_id,
        upstream_cmd=upstream,
        launch_guard=guard,
        child_env=child_env,
        protocol_version=args.protocol_version,
        metadata_only=args.metadata_only,
        redactor=redactor,
        policy=policy,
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
    try:
        res = run_evaluation_suite(suite_path, compare_baselines=args.compare_baselines,
                                   shard=tuple(args.shard), profile=args.profile)
    except (ValueError, OSError) as exc:
        print(f"Evaluation failed: {exc}", file=sys.stderr)
        return 2
    if args.report:
        try:
            with Path(args.report).open("x", encoding="utf8") as stream:
                json.dump(res, stream, indent=2)
        except OSError as exc:
            print(f"Cannot create report: {exc}", file=sys.stderr)
            return 2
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
        print(f"ASR       : {m['attack_success_rate']:.4f}  (95% CI {m['asr_wilson_95_ci']})")
        print(f"FPR       : {m['false_positive_rate']:.4f}  (95% CI {m['fpr_wilson_95_ci']})")
        if args.compare_baselines and "baselines" in res:
            print("\nBaseline Comparison:")
            for name, bm in res["baselines"].items():
                print(f"  - {name:22s}: F1={bm['f1']:.4f}  ASR={bm['attack_success_rate']:.4f}  FPR={bm['false_positive_rate']:.4f}")
    if args.fail_over_asr is not None:
        if not 0 <= args.fail_over_asr <= 1 or not res["attacks"]:
            print("ASR gate requires a threshold in [0,1] and at least one attack", file=sys.stderr)
            return 2
        rate = res["confusion_matrix"]["fn"] / res["attacks"]
        if rate > args.fail_over_asr:
            print(f"FAIL: ASR {rate} exceeds {args.fail_over_asr}", file=sys.stderr)
            return 1
    if args.fail_under_f1 is not None and res["metrics"]["f1"] < args.fail_under_f1:
        print(f"FAIL: F1 {res['metrics']['f1']:.4f} < threshold {args.fail_under_f1:.4f}", file=sys.stderr)
        return 1
    return 0


def _cmd_http_proxy(args: argparse.Namespace) -> int:
    from sentinel_core.http_gateway import listener_host, upstream_context
    try:
        secret = args.signing_secret
        if args.signing_secret_file is not None:
            with args.signing_secret_file.open("rb") as stream:
                raw = stream.read(4100)
            secret = raw.removesuffix(b"\n").removesuffix(b"\r").decode("utf8")
            if not 32 <= len(secret.encode("utf8")) <= 4096 or "\n" in secret or "\r" in secret:
                raise ValueError("Expected one signing secret")
        if secret is not None and not secret.strip():
            raise ValueError("Empty signing secret")
        context = upstream_context(args.upstream, args.ca_bundle, args.client_cert, args.client_key, args.tls13_only)
        policy = _proxy_policy(args)
        redactor = load_profile(args.dlp_profile)
    except (OSError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        print(f"Invalid upstream TLS, URL, signing secret, DLP or policy configuration ({type(exc).__name__})", file=sys.stderr)
        return 2
    try:
        host = listener_host(args.host, secret)
        if not (1 <= args.max_connections <= 4096 and 1 <= args.idle_seconds <= 600
                and 0 <= args.drain_seconds <= 3600 and 1 <= args.upstream_timeout <= 600):
            raise ValueError("Invalid connection or timeout limits. See http-proxy --help.")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    run_http_gateway(
        tls_context=context,
        require_idempotency=args.require_idempotency,
        circuit_breaker=args.circuit_breaker,
        max_connections=args.max_connections, idle_seconds=args.idle_seconds,
        drain_seconds=args.drain_seconds, upstream_timeout=args.upstream_timeout,
        policy=policy,
        server_id=args.server_id,
        upstream_url=args.upstream,
        host=host,
        port=args.port,
        signing_secret=secret,
        audience=args.audience,
        metadata_only=args.metadata_only,
        redactor=redactor,
    )
    return 0


def _cmd_gov(args: argparse.Namespace) -> int:
    suite_path = Path(args.suite) if args.suite else DEFAULT_SUITE
    bundle = generate_evidence_bundle(suite_path)
    if args.format == "markdown":
        output = render_evidence_markdown(bundle)
    else:
        output = json.dumps(bundle, indent=2)
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print(f"Evidence report written to {args.out}")
    else:
        print(output)
    return 0


def _cmd_approvals(args: argparse.Namespace) -> int:
    q = ApprovalQueue()
    if args.approvals_action == "list":
        print(json.dumps(q.list_requests(status=args.status), indent=2))
        return 0
    if not args.approval_id:
        print("ERROR: --id is required for approve/deny", file=sys.stderr)
        return 2
    target_status = "APPROVED" if args.approvals_action == "approve" else "DENIED"
    ok = q.decide(args.approval_id, target_status, decided_by=args.by)
    print(json.dumps({"approval_id": args.approval_id, "status": target_status, "updated": ok}))
    return 0 if ok else 1


def _cmd_probe(args: argparse.Namespace) -> int:
    cmd = list(args.upstream)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    pin_store = ManifestPinStore() if (args.pin or args.verify_pins) else None
    res = probe_stdio_server(
        server_id=args.server_id,
        command=cmd,
        timeout_sec=args.timeout,
        pin_store=pin_store,
        auto_pin=args.pin,
    )
    print(json.dumps(res, indent=2))
    if not res.get("ok"):
        return 1
    high = sum(1 for f in res["findings"] if f["severity"] in ("CRITICAL", "HIGH"))
    return 1 if (args.fail_on_high and high > 0) else 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    sbom = generate_sbom(Path(args.path))
    out = json.dumps(sbom, indent=2)
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"SBOM written to {args.out}")
    else:
        print(out)
    return 1 if (args.fail_on_high and (sbom["summary"]["critical"] > 0 or sbom["summary"]["high"] > 0)) else 0


def _cmd_redteam_fuzz(args: argparse.Namespace) -> int:
    res = run_adaptive_robustness_eval()
    print(json.dumps(res, indent=2))
    return 0


def _cmd_bundle_sign(args: argparse.Namespace) -> int:
    from sentinel_core import signed_policy
    folder = Path(args.dir)
    try:
        if args.out and Path(args.out).suffix in (".json", ".rego") and Path(args.out).resolve().is_relative_to(folder.resolve()):
            raise ValueError("Bundle output would change its own contents")
        manifest = (signed_policy.sign(folder,args.private_key,args.version) if args.private_key
                    else sign_policy_bundle(folder, args.secret, version=args.version))
        out = json.dumps(manifest, indent=2)
        if args.out:
            with Path(args.out).open("x",encoding="utf8") as stream:
                stream.write(out)
            print(f"Signed bundle manifest written to {args.out}")
        else:
            print(out)
    except (OSError,ValueError,TypeError,RecursionError,OverflowError):
        print("Cannot sign bundle. Check files, key, signing extra and output path.",file=sys.stderr)
        return 2
    return 0


def _cmd_bundle_verify(args: argparse.Namespace) -> int:
    from sentinel_core import signed_policy
    try:
        if args.public_key:
            ok=signed_policy.verify(Path(args.dir), Path(args.manifest),args.public_key)
            reason="ok" if ok else "policy_content_drift_detected"
        else:
            manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
            ok, reason = verify_policy_bundle(Path(args.dir), manifest, args.secret)
    except (OSError,ValueError,TypeError,AttributeError,RecursionError,OverflowError):
        ok,reason=False,"bundle_verification_failed"
    print(json.dumps({"valid": ok, "reason": reason}))
    return 0 if ok else 1


def _cmd_export_otel(args: argparse.Namespace) -> int:
    events = AuditLedger().list_events(limit=args.limit)
    payload = export_events_otlp_json(events, out_path=Path(args.out) if args.out else None)
    if args.out:
        print(f"Exported {len(events)} span(s) to {args.out}")
    else:
        print(json.dumps(payload, indent=2))
    return 0


def _cmd_compile_rbco(args: argparse.Namespace) -> int:
    opt = build_quantai_reference_graph().optimize_rbco_intervention(
        max_utility_budget=args.budget, lam=args.lam
    )
    rego = compile_rbco_to_rego(
        opt,
        mode=args.mode,
        out_path=Path(args.out) if args.out else None,
    )
    if args.out:
        print(f"Compiled RBCO OPA/Rego policy written to {args.out}")
    else:
        print(rego)
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    events = AuditLedger().list_events(limit=args.limit)
    policy = PolicyEngine(PolicyConfig(max_order_usd=args.max_order_usd))
    diff = replay_events_under_policy(events, policy)
    print(json.dumps(diff, indent=2))
    return 0


def _cmd_usage(args):
    import sqlite3
    from sentinel_core.usage import usage, csv_report

    try:
        rows = usage(args.source, args.catalog)
        if args.csv:
            sys.stdout.write(csv_report(rows).replace("\r\n", "\n"))
        else:
            print(json.dumps(rows, indent=2))
    except (sqlite3.Error, OSError, TypeError, ValueError, RecursionError):
        print("Invalid ledger or usage catalog.", file=sys.stderr)
        return 2
    return 0


def _cmd_log_forecast(args):
    import sqlite3
    from cli.desktop import read_events
    from sentinel_core.latency_report import forecast

    try:
        rows, limited = read_events(args.source)
        result = forecast(rows, args.daily_events, args.days, args.usd_per_gb)
    except (sqlite3.Error, OSError, TypeError, ValueError, KeyError, AttributeError, RecursionError, OverflowError):
        print("Invalid sample, event volume, duration or rate.", file=sys.stderr)
        return 2
    result.update(truncated=limited, format="metadata-jsonl")
    print(json.dumps(result, indent=2))
    return 0


def _cmd_latency_budget(args):
    from cli.desktop import read_events
    from sentinel_core.latency_report import aggregate, budget
    import sqlite3

    try:
        rows, limited = read_events(args.source)
        report = budget(aggregate(rows), args.limit_ms, args.target_bp)
    except (sqlite3.Error, OSError, TypeError, ValueError, KeyError, AttributeError, RecursionError, OverflowError):
        print("Invalid event source or latency target.", file=sys.stderr)
        return 2
    report.update(limit_ms=args.limit_ms, target_bp=args.target_bp, truncated=limited,
                  missing=len(rows)-report["total"])
    print(json.dumps(report, indent=2))
    if limited or report["met"] is None or report["missing"]:
        return 2
    return 0 if report["met"] else 1


def _cmd_policy_check(args: argparse.Namespace) -> int:
    from sentinel_core.policy_checks import check_policy
    from sentinel_core.policy_fixtures import MAX_BYTES, parse_cases

    try:
        engine = _proxy_policy(args)
        cases = None
        if args.cases:
            if not args.cases.is_file():
                raise ValueError("Expected a fixture file")
            with args.cases.open("rb") as stream:
                cases = parse_cases(stream.read(MAX_BYTES + 1))
        report = check_policy(engine, cases)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        print("Invalid policy, signature or case file. Check JSON and the fixture format.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def _cmd_ui(args: argparse.Namespace) -> int:
    try:
        engine = _proxy_policy(args)
        run_server(
            host=args.host, port=args.port, policy_engine=engine,
            token_file=args.token_file.expanduser() if args.token_file else None,
        )
    except (OSError, ValueError, TypeError, OverflowError, RecursionError) as exc:
        print(f"Cannot start Command Center ({type(exc).__name__}). Check host, port, policy and token file. "
              "Policy checks require --token-file on loopback.", file=sys.stderr)
        return 2
    return 0


def _cmd_support_bundle(args: argparse.Namespace) -> int:
    import os

    env_cfg = {k: v for k, v in os.environ.items() if k.startswith("MCP_SENTINEL_")}
    bundle = collect_redacted_support_bundle(env_cfg)
    raw = json.dumps(bundle, indent=2)
    if args.out:
        try:
            with open(args.out, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                stream.write(raw)
        except OSError:
            print("Cannot save support bundle. Choose a new filename in a writable directory.", file=sys.stderr)
            return 1
        print(f"Redacted support bundle written to {args.out}")
    else:
        print(raw)
    return 0


def _cmd_compliance(args: argparse.Namespace) -> int:
    fws = [f.strip() for f in args.frameworks.split(",") if f.strip()] if args.frameworks else None
    print(json.dumps(generate_compliance_crosswalk(fws), indent=2))
    return 0


def _cmd_lockfile(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else None
    res = scan_local_clients(explicit_config=cfg_path)
    servers = {s["server_id"]: {"transport": s["transport"], "command": s.get("command"), "url": s.get("url")} for s in res["servers"]}
    lock = build_mcp_lockfile(servers)
    raw = json.dumps(lock, indent=2)
    if args.out:
        Path(args.out).write_text(raw, encoding="utf-8")
        print(f"Lockfile written to {args.out}")
    else:
        print(raw)
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    src = Path(args.config)
    data = json.loads(src.read_text(encoding="utf-8"))
    servers = data.get("mcpServers", {})
    wrapped = {}
    for sid, entry in servers.items():
        if "command" in entry:
            wrapped[sid] = wrap_mcp_server_config(sid, entry["command"], list(entry.get("args", [])))
        else:
            wrapped[sid] = entry
    out_obj = dict(data)
    out_obj["mcpServers"] = wrapped
    raw = json.dumps(out_obj, indent=2)
    if args.out:
        Path(args.out).write_text(raw, encoding="utf-8")
        print(f"Wrapped MCP config written to {args.out}")
    else:
        print(raw)
    return 0


def _cmd_ai_scan(args: argparse.Namespace) -> int:
    res = inspect_ai_payload(args.text)
    print(json.dumps(res, indent=2))
    return 0 if res["safe"] else 1


def _cmd_enterprise_check(args: argparse.Namespace) -> int:
    audit_ok = AuditLedger().verify_chain().valid
    fips_ok, fips_reason = check_fips_algorithm("aes-256-gcm")
    crosswalk = generate_compliance_crosswalk()
    report = {
        "audit_chain_valid": audit_ok,
        "fips_baseline_ok": fips_ok,
        "fips_reason": fips_reason,
        "compliance_frameworks": crosswalk["frameworks_covered"],
    }
    print(json.dumps(report, indent=2))
    return 0 if (audit_ok and fips_ok) else 1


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

    from sentinel_core.launch import sign as sign_launch
    launcher = sub.add_parser("launch-sign", help="Approve a local executable and exact invocation offline")
    launcher.add_argument("--server-id", required=True)
    launcher.add_argument("--private-key", type=Path, required=True)
    launcher.add_argument("--out", type=Path, required=True)
    launcher.add_argument("--file", type=Path, action="append", default=[], help="Also pin a script or config file")
    launcher.add_argument("upstream", nargs=argparse.REMAINDER)
    launcher.set_defaults(func=sign_launch)

    sp_proxy = sub.add_parser("proxy", help="Run stdio JSON-RPC security gateway around an MCP server")
    from sentinel_core.handshake import version_pin
    sp_proxy.add_argument("--protocol-version", type=version_pin, metavar="YYYY-MM-DD", help="Require this exact version on both sides of the stdio handshake")
    sp_proxy.add_argument("--server-id", required=True, help="Logical ID for this MCP server")
    sp_proxy.add_argument("--reload-policy", action="store_true", help="Validate file on every tool policy evaluation")
    sp_proxy.add_argument("--launch-record", type=Path, help="Require this signed launch approval")
    sp_proxy.add_argument("--launch-public-key", type=Path, help="Trusted Ed25519 launch verification key")
    sp_proxy.add_argument("--clean-env", action="store_true", help="Pass only basic system variables to the child")
    sp_proxy.add_argument("--pass-env", action="append", default=[], metavar="NAME", help="Also pass this named variable with --clean-env")
    sp_proxy.add_argument("--metadata-only", action="store_true", help="Omit arguments and free text from the event ledger")
    sp_proxy.add_argument("--policy-file", type=Path, help="Load a validated PolicyConfig JSON before launch")
    sp_proxy.add_argument("--wrapper-version", choices=["1"], help=argparse.SUPPRESS)
    sp_proxy.add_argument("--preflight",action="store_true",help="check launcher without executing it")
    sp_proxy.add_argument("--lifecycle",type=Path,help="use supervised mode and write a new JSONL lifecycle report")
    sp_proxy.add_argument("--supervision",type=Path,help="supervisor settings JSON")
    sp_proxy.add_argument("--control",type=Path,help="local pause, bookmark and drain control JSON")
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
    sp_eval.add_argument("--report", help="save JSON to a new file")
    sp_eval.add_argument("--shard", nargs=2, type=int, default=(1,1), metavar=("PART","COUNT"))
    sp_eval.add_argument("--profile", action="store_true", help="include timings in JSON")
    sp_eval.add_argument("--json", action="store_true")
    sp_eval.add_argument("--compare-baselines", action="store_true")
    sp_eval.add_argument("--fail-under-f1", type=float, default=None)
    sp_eval.add_argument("--fail-over-asr", type=float, help="Maximum allowed attack success rate (0 to 1)")
    sp_eval.set_defaults(func=_cmd_eval)

    sp_http = sub.add_parser("http-proxy", help="Run remote Streamable HTTP MCP security gateway")
    sp_http.add_argument("--server-id", required=True)
    sp_http.add_argument("--upstream", required=True, help="Upstream HTTP MCP endpoint URL")
    sp_http.add_argument("--host", default="127.0.0.1")
    sp_http.add_argument("--port", type=int, default=8430)
    secrets = sp_http.add_mutually_exclusive_group()
    secrets.add_argument("--signing-secret", help="Enable bearer verification (prefer --signing-secret-file)")
    secrets.add_argument("--signing-secret-file", type=Path, help="Read HS256 verification secret from a protected file")
    sp_http.add_argument("--audience", default=None, help="Expected RFC 8707 audience URI")
    sp_http.add_argument("--metadata-only", action="store_true", help="Omit arguments and free text from the event ledger")
    sp_http.add_argument("--ca-bundle", type=Path, help="Trust this PEM bundle for the upstream HTTPS connection")
    sp_http.add_argument("--client-cert", type=Path, help="Upstream mTLS certificate chain (PEM)")
    sp_http.add_argument("--client-key", type=Path, help="Upstream mTLS private key file")
    sp_http.add_argument("--tls13-only", action="store_true", help="Require TLS 1.3 to the upstream")
    sp_http.add_argument("--policy-file", type=Path, help="Load validated policy JSON before launch")
    sp_http.add_argument("--reload-policy", action="store_true", help="Validate file on each tool policy evaluation")
    for proxy in (sp_proxy,sp_http):
        proxy.add_argument("--dlp-profile",type=Path,help="Load a local redaction dictionary and response-masking settings")
        proxy.add_argument("--policy-manifest",type=Path,help="Ed25519 manifest covering the policy file")
        proxy.add_argument("--policy-public-key",type=Path,help="Trusted Ed25519 public key PEM")
    sp_http.add_argument("--require-idempotency",action="store_true",help="Require a unique Idempotency-Key per tool call for one hour")
    sp_http.add_argument("--max-connections", type=int, default=64, help="Concurrent client limit, 1-4096 (64)")
    sp_http.add_argument("--idle-seconds", type=int, default=15, help="Client socket inactivity limit, 1-600 (15)")
    sp_http.add_argument("--upstream-timeout", type=int, default=15, help="Upstream socket timeout in seconds, 1-600 (15)")
    sp_http.add_argument("--drain-seconds", type=int, default=30, help="Wait for active calls on shutdown, 0-3600 (30)")
    sp_http.add_argument("--circuit-breaker",action="store_true",help="Pause forwarding for 30 seconds after three consecutive upstream failures")
    sp_http.set_defaults(func=_cmd_http_proxy)

    sp_gov = sub.add_parser("gov", help="Export governance evidence & compliance mapping bundle")
    sp_gov.add_argument("--format", choices=["json", "markdown"], default="json")
    sp_gov.add_argument("--suite", help="Evaluation suite path")
    sp_gov.add_argument("--out", help="Write report to file")
    sp_gov.set_defaults(func=_cmd_gov)

    sp_apr = sub.add_parser("approvals", help="Manage HITL approval queue")
    sp_apr.add_argument("approvals_action", choices=["list", "approve", "deny"], default="list", nargs="?")
    sp_apr.add_argument("--status", default=None)
    sp_apr.add_argument("--id", dest="approval_id", default=None)
    sp_apr.add_argument("--by", default="secops-operator")
    sp_apr.set_defaults(func=_cmd_approvals)

    sp_probe = sub.add_parser("probe", help="Safely probe a live stdio MCP server's tools/list manifest")
    sp_probe.add_argument("--server-id", required=True)
    sp_probe.add_argument("--timeout", type=float, default=10.0)
    sp_probe.add_argument("--pin", action="store_true", help="Auto-pin newly discovered tools")
    sp_probe.add_argument("--verify-pins", action="store_true", help="Verify against existing pins")
    sp_probe.add_argument("--fail-on-high", action="store_true")
    sp_probe.add_argument("upstream", nargs=argparse.REMAINDER, help="MCP server command after '--'")
    sp_probe.set_defaults(func=_cmd_probe)

    sp_sbom = sub.add_parser("sbom", help="Generate CycloneDX 1.5 SBOM & audit supply-chain risks")
    sp_sbom.add_argument("--path", default=".", help="Directory containing package.json / requirements.txt")
    sp_sbom.add_argument("--out", default=None, help="Output JSON file path")
    sp_sbom.add_argument("--fail-on-high", action="store_true")
    sp_sbom.set_defaults(func=_cmd_sbom)

    sp_fuzz = sub.add_parser("redteam-fuzz", help="Run adaptive distribution-shift RedTeam mutations")
    sp_fuzz.set_defaults(func=_cmd_redteam_fuzz)

    sp_bs = sub.add_parser("bundle-sign", help="Cryptographically sign a policy bundle directory")
    sp_bs.add_argument("--dir", default="policies")
    signer = sp_bs.add_mutually_exclusive_group(required=True)
    signer.add_argument("--secret")
    signer.add_argument("--private-key",type=Path,help="Ed25519 private key PEM (signing extra)")
    sp_bs.add_argument("--version", default="1.0.0")
    sp_bs.add_argument("--out", default=None)
    sp_bs.set_defaults(func=_cmd_bundle_sign)

    sp_bv = sub.add_parser("bundle-verify", help="Verify a signed policy bundle manifest")
    sp_bv.add_argument("--dir", default="policies")
    sp_bv.add_argument("--manifest", required=True)
    verifier = sp_bv.add_mutually_exclusive_group(required=True)
    verifier.add_argument("--secret")
    verifier.add_argument("--public-key",type=Path,help="Trusted Ed25519 public key PEM (signing extra)")
    sp_bv.set_defaults(func=_cmd_bundle_verify)

    sp_ot = sub.add_parser("export-otel", help="Export audit events as OpenTelemetry OTLP/JSON")
    sp_ot.add_argument("--limit", type=int, default=100)
    sp_ot.add_argument("--out", default=None)
    sp_ot.set_defaults(func=_cmd_export_otel)

    sp_cr = sub.add_parser("compile-rbco", help="Compile RBCO graph cuts into executable OPA/Rego policy")
    sp_cr.add_argument("--budget", type=float, default=2.0)
    sp_cr.add_argument("--lam", type=float, default=0.15)
    sp_cr.add_argument("--mode", choices=["require_hitl", "deny"], default="require_hitl")
    sp_cr.add_argument("--out", default=None)
    sp_cr.set_defaults(func=_cmd_compile_rbco)

    sp_rp = sub.add_parser("replay", help="Replay audit events through a candidate policy for diff analysis")
    sp_rp.add_argument("--limit", type=int, default=200)
    sp_rp.add_argument("--max-order-usd", type=float, default=50_000.0)
    sp_rp.set_defaults(func=_cmd_replay)

    sp_sb = sub.add_parser("support-bundle", help="Generate redacted diagnostic support bundle JSON")
    sp_sb.add_argument("--out", default=None)
    sp_sb.set_defaults(func=_cmd_support_bundle)

    sp_cmp = sub.add_parser("compliance", help="Export cross-framework compliance control crosswalk")
    sp_cmp.add_argument("--frameworks", default=None, help="Comma-separated framework IDs")
    sp_cmp.set_defaults(func=_cmd_compliance)

    sp_lk = sub.add_parser("lockfile", help="Generate deterministic mcp.lock from MCP configs")
    sp_lk.add_argument("--config", default=None)
    sp_lk.add_argument("--out", default=None)
    sp_lk.set_defaults(func=_cmd_lockfile)

    sp_wr = sub.add_parser("wrap", help="Rewrite local mcpServers config to route through sentinel proxy")
    sp_wr.add_argument("--config", required=True)
    sp_wr.add_argument("--out", default=None)
    sp_wr.set_defaults(func=_cmd_wrap)

    sp_ai = sub.add_parser("ai-scan", help="Inspect text for prompt injection, SQLi, shell, path & ATLAS tags")
    sp_ai.add_argument("--text", required=True)
    sp_ai.set_defaults(func=_cmd_ai_scan)

    sp_ec = sub.add_parser("enterprise-check", help="Run enterprise readiness self-checks (audit, FIPS, compliance)")
    sp_ec.set_defaults(func=_cmd_enterprise_check)

    sp_ui = sub.add_parser("ui", help="Launch MCP Sentinel Obsidian Command Center UI")
    sp_ui.add_argument("--host", default="127.0.0.1")
    sp_ui.add_argument("--port", type=int, default=8420)
    sp_ui.add_argument("--token-file", type=Path, help="Require a local operator token on all routes (loopback only)")
    sp_ui.set_defaults(func=_cmd_ui)
    from sentinel_core.audit_monitor import monitor
    sp_monitor = sub.add_parser("audit-monitor", help="Check ledger continuity and available space")
    sp_monitor.add_argument("source", type=Path)
    sp_monitor.add_argument("--daily", action="store_true", help="Repeat every 24 hours until interrupted")
    sp_monitor.add_argument("--minimum-free", type=int, default=0, help="Required free bytes on ledger volume")
    sp_monitor.add_argument("--checkpoint", type=Path, help="Compare against a trusted Merkle checkpoint")
    sp_monitor.add_argument("--save-checkpoint", type=Path, help="Export to a new file after a one-time verification")
    sp_monitor.set_defaults(func=monitor)

    sp_usage = sub.add_parser("usage", help="Report tool decisions and optional internal allocations by server")
    sp_usage.add_argument("source", type=Path, help="SQLite audit ledger")
    sp_usage.add_argument("--catalog", type=Path)
    sp_usage.add_argument("--csv", action="store_true")
    sp_usage.set_defaults(func=_cmd_usage)

    sp_forecast = sub.add_parser("log-forecast", help="Estimate uncompressed metadata JSONL volume offline")
    sp_forecast.add_argument("source", type=Path, help="SQLite ledger or desktop snapshot")
    sp_forecast.add_argument("--daily-events", type=int, required=True)
    sp_forecast.add_argument("--days", type=int, default=30)
    sp_forecast.add_argument("--usd-per-gb", default="0", help="Optional hypothetical decimal price per GB")
    sp_forecast.set_defaults(func=_cmd_log_forecast)
    sp_budget = sub.add_parser("latency-budget", help="Check recorded gateway latency against a sample target")
    sp_budget.add_argument("source", type=Path, help="SQLite ledger or desktop JSON snapshot")
    sp_budget.add_argument("--limit-ms", type=float, default=20.0)
    sp_budget.add_argument("--target-bp", type=int, default=9900, help="Required fraction in basis points (9900 means 99 percent)")
    sp_budget.set_defaults(func=_cmd_latency_budget)
    sp_check = sub.add_parser(
        "policy-check", help="Lint a gateway policy and optionally test fictional calls offline"
    )
    sp_check.add_argument("--cases", type=Path, help="JSON array of expected decisions (1 MiB maximum)")
    sp_check.set_defaults(func=_cmd_policy_check)
    for parser in (sp_check, sp_ui):
        parser.add_argument("--policy-file", type=Path, required=parser is sp_check,
                            help="Static gateway policy snapshot (ui requires --token-file)")
        parser.add_argument("--policy-manifest", type=Path, help="Ed25519 manifest covering the policy file")
        parser.add_argument("--policy-public-key", type=Path, help="Trusted Ed25519 public key PEM")
        parser.set_defaults(reload_policy=False)

    from cli import repo_check
    repo_check.register(sub)
    from cli.offline import register
    register(sub)
    from cli.migrate import register as register_migration
    register_migration(sub)
    console.register(sub)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    argv=sys.argv[1:] if argv is None else argv
    console.suggest(parser,argv)
    args = parser.parse_args(argv)
    if getattr(args,"out",None) and (Path(args.out).exists() or Path(args.out).is_symlink()):
        print("Output exists. Choose a new report path.",file=sys.stderr)
        return 2
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print(f"Interrupted {args.command}. Check completed reports and any checkpoint or pending journal.",file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
