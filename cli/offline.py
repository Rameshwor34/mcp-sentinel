"""Offline, read-only inspection commands with optional new output files."""

import csv
import time
from cli import console
import json
import sys
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path

from sentinel_core import catalog_review, inventory, transcript
from sentinel_core import archive_review, graph_review
from sentinel_core.graph import build_quantai_reference_graph
from sentinel_core.eval_harness import compare_runs
from sentinel_core import scan_review
from sentinel_core import export_mask
from sentinel_core import lineage
from sentinel_core import incidents
from sentinel_core import reviewer
from sentinel_core import contracts
from sentinel_core import trends
from sentinel_core import learning
from sentinel_core import quality
from sentinel_core import maintenance
from sentinel_core import planner
from sentinel_core import traffic
from sentinel_core import delivery_lab
from sentinel_core import replay_study
from sentinel_core import workbench
from sentinel_core import schema_examples
from sentinel_core import catalog_store, lock_review
from sentinel_core.governance import ApprovalQueue


def load(path):
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream)


def execute(args):
    if args.action == "learn":
        return learning.sandbox(args.lesson, args.progress_file)
    if args.action == "docs":
        result = learning.check_docs(args.root, args.words, args.fragments, args.verify)
        if args.notes:
            with args.notes.open("x", encoding="utf8") as stream:
                stream.write(result["release_notes"])
        return result
    if args.action == "rehearse":
        result = quality.rehearsal(
            args.seed,
            args.repeats,
            args.registry,
            load(args.previous) if args.previous else None,
            args.ratio,
        )
        if args.html:
            with args.html.open("x", encoding="utf8") as stream:
                stream.write(quality.heatmap(result))
        return result
    if args.action == "maintenance":
        if args.benchmark is not None:
            return maintenance.benchmark(args.benchmark)
        if not args.file:
            raise ValueError("database required")
        if args.backups:
            return maintenance.snapshots(
                args.file, args.backups, args.count, args.interval
            )
        callback = (
            (lambda n, total: print(f"Checking row {n}/{total}", file=sys.stderr))
            if args.progress
            else None
        )
        return maintenance.health(
            args.file,
            log=args.history,
            verify=args.verify,
            progress=callback,
            rehearse=args.dry_run,
            checkpoint=args.checkpoint,
        )
    if args.action == "plan":
        if args.example:
            return planner.example()
        if not args.file:
            raise ValueError("planning inputs required")
        data = load(args.file)
        report = planner.solve(data, load(args.previous) if args.previous else None)
        if args.html:
            with args.html.open("x", encoding="utf8") as stream:
                stream.write(planner.render(data, report))
        return report
    if args.action == "capacity":
        if args.example:
            return traffic.fixture()
        if not args.file:
            raise ValueError("job inventory required")
        spec = load(args.file)
        return {
            key: traffic.simulate(spec, config)
            for key, config in spec["policies"].items()
        }
    if args.action == "deliveries":
        if args.example:
            return delivery_lab.fixture(args.profile or "generic")
        if args.profile:
            raise ValueError("use --profile with --example")
        if not args.file:
            raise ValueError("fixture required")
        spec = load(args.file)
        result = delivery_lab.exercise(
            spec,
            send=args.loopback,
            previous=load(args.previous) if args.previous else None,
            select=args.select,
        )
        if args.queue:
            retry = {
                k
                for entries in result.get("dead_letters", {}).values()
                for k in entries
            }
            remaining = [
                r
                for r in spec["events"]
                if not args.loopback
                or r["id"] in retry
                or r["id"] not in result["selected"]
            ]
            with args.queue.open("x", encoding="utf8") as stream:
                json.dump(dict(spec, events=remaining), stream, indent=2)
        return result
    if args.action == "catalog":
        if args.accept and args.out:
            raise ValueError("save reports separately from acceptance")
        return catalog_store.review(
            args.db,
            args.server,
            candidate=lock_review.read(args.stage) if args.stage else None,
            accept=args.accept,
            author=args.author,
            comment=args.comment,
            tool=args.tool,
            field=args.field,
            rehearse=args.rehearse,
        )
    if args.action == "locks":
        if args.schema:
            return lock_review.SCHEMA
        base = lock_review.read(args.base) if args.base else None
        if args.fixture:
            return lock_review.fixture(base, args.fixture)
        if args.merge or args.upgrade:
            if not args.write or not base:
                raise ValueError("select base and new output path")
            lock = lock_review.upgrade(base)
            if args.merge:
                lock = lock_review.reconcile(
                    lock,
                    *(lock_review.upgrade(lock_review.read(p)) for p in args.merge),
                )
            result = {
                "servers": len(lock["servers"]),
                "masked_categories": export_mask.clean(lock)[1]["counts"],
            }
        else:
            if not args.files or (args.frozen and (args.write or not base)):
                raise ValueError(
                    "select configs and an existing base for read-only frozen checks"
                )
            result, lock = lock_review.inspect(
                args.files,
                base,
                args.root,
                args.only,
                args.platform,
                [lock_review.read(p) for p in args.history],
                args.budget,
            )
        if args.write:
            with args.write.open("x", encoding="utf8") as stream:
                json.dump(lock, stream, indent=2, sort_keys=True)
        return result
    if args.action == "design":
        if args.example:
            return workbench.template()
        if not args.file:
            raise ValueError("select a design document")
        result = workbench.analyze(
            args.file,
            boolean=args.boolean,
            at=args.at,
            offsets=args.offset,
            subject=args.subject,
        )
        if args.editor:
            page = workbench.editor(args.file, at=args.at)
            with args.editor.open("x", encoding="utf8") as stream:
                stream.write(page)
        if args.format:
            with args.format.open("x", encoding="utf8") as stream:
                json.dump(load(args.file), stream, indent=2, ensure_ascii=False)
        return result
    if args.action == "study":
        if args.example:
            return replay_study.example()
        if not args.settings:
            raise ValueError("settings required")
        rows = load(args.events) if args.events else []
        result = replay_study.study(
            rows,
            load(args.settings),
            args.checkpoint,
            load(args.golden) if args.golden else None,
        )
        if args.save_expected:
            with args.save_expected.open("x", encoding="utf8") as stream:
                json.dump(result["expected"], stream, indent=2)
        return result
    if args.action == "trends":
        if args.example:
            return trends.fixture()
        if not args.file or (args.freeze and not args.previous):
            raise ValueError("input and frozen reference required")
        result = trends.report(
            load(args.file),
            load(args.config) if args.config else None,
            load(args.previous) if args.previous else None,
            window=args.hours,
            unit=args.unit,
            freeze=args.freeze,
        )
        if args.html:
            with args.html.open("x", encoding="utf8") as stream:
                stream.write(trends.render(result))
        if args.baseline_out:
            with args.baseline_out.open("x", encoding="utf8") as stream:
                json.dump(
                    {
                        "baseline": result["baseline"],
                        "objective_history": result["objective_history"],
                    },
                    stream,
                    indent=2,
                )
        return result
    if args.action == "contract":
        spec = load(args.spec)
        result = contracts.inspect(
            spec,
            load(args.previous) if args.previous else None,
            load(args.coverage) if args.coverage else None,
        )
        for path, render in (
            (args.html, contracts.explorer),
            (args.types, contracts.declarations),
        ):
            if path:
                document = render(spec)
                with path.open("x", encoding="utf8") as stream:
                    stream.write(document)
        return result
    if args.action == "reviews":
        if args.training:
            if args.change or args.policy:
                raise ValueError("initialize training separately")
            return reviewer.training(args.db)
        if not args.db.is_file() or (args.change and args.out):
            raise ValueError("select existing queue and export separately")
        return reviewer.board(
            ApprovalQueue(args.db),
            load(args.policy) if args.policy else None,
            load(args.change) if args.change else None,
            args.one,
        )
    if args.action == "incidents":
        if args.change and (args.postmortem or args.out):
            raise ValueError("export reports separately from edits")
        report = incidents.board(
            args.db,
            exercise=args.exercise,
            change=load(args.change) if args.change else None,
            rows=load(args.alerts)["rows"] if args.alerts else (),
            since=args.since,
            search=args.search,
            archived=args.archived,
        )
        if args.postmortem:
            key, dest = args.postmortem
            document = incidents.markdown(report, key)
            with Path(dest).open("x", encoding="utf8") as stream:
                stream.write(document)
        return report
    if args.action == "lineage":
        if args.example:
            return lineage.example()
        if not args.file:
            raise ValueError("expected a lineage file")
        result = lineage.inspect(
            load(args.file),
            focus=args.focus,
            depth=args.depth,
            label=args.label,
            previous=load(args.previous) if args.previous else None,
        )
        if args.html:
            with args.html.open("x", encoding="utf8") as stream:
                stream.write(lineage.diagram(result))
        if args.evidence:
            with args.evidence.open("x", encoding="utf8") as stream:
                json.dump(
                    {
                        "events": [r["id"] for r in result["events"]],
                        "links": result["links"],
                    },
                    stream,
                    indent=2,
                )
        return result
    if args.action == "mask":
        if args.review:
            if args.demo or args.export or not args.file:
                raise ValueError("review requires a fixture file only")
            return export_mask.review_channels(
                load(args.file), load(args.policy) if args.policy else None
            )
        if args.demo and (args.file or args.policy):
            raise ValueError("synthetic preview accepts no external data")
        if not args.demo and not args.file:
            raise ValueError("choose demo or file")
        data = export_mask.EXAMPLE if args.demo else load(args.file)
        clean, report = export_mask.clean(
            data, load(args.policy) if args.policy else None
        )
        if args.export:
            with args.export.open("x", encoding="utf8") as stream:
                json.dump(clean, stream, indent=2)
        if args.demo:
            report.update(original=data, preview=clean)
        return report
    if args.action == "review":
        if args.glossary:
            return scan_review.glossary()
        if not args.files or (args.gate and not args.baseline):
            raise ValueError("select files and supply a baseline for gating")
        return scan_review.review(
            args.files,
            load(args.settings) if args.settings else None,
            load(args.baseline) if args.baseline else None,
            args.server,
            args.rule,
        )
    if args.action == "eval-diff":
        return compare_runs([load(path) for path in args.files])
    if args.action == "storage-review":
        return archive_review.storage(
            args.file, args.baseline, args.rehearse, args.minimum_free
        )
    if args.action == "investigate":
        report = archive_review.investigate(
            args.file,
            args.trace,
            args.anchor,
            args.neighbors,
            args.gap,
            load(args.case) if args.case else None,
        )
        if args.folder:
            report["evidence"] = archive_review.case_folder(report, args.folder)
        if args.handoff:
            with args.handoff.open("x", encoding="utf8") as stream:
                json.dump(report["handoff"], stream, indent=2)
        return report
    if args.action == "explore":
        if args.fixture:
            graph = graph_review.fixture(args.fixture.read_text(encoding="utf-8-sig"))
        elif args.file:
            graph = load(args.file)
        else:
            graph = build_quantai_reference_graph().to_dict()
        result = graph_review.explore(
            graph,
            args.start,
            args.target,
            args.hops,
            args.relation,
            load(args.previous) if args.previous else None,
        )
        if args.timeline:
            history = [load(p) for p in args.earlier]
            if args.previous:
                history.append(load(args.previous))
            page = graph_review.timeline([*history, graph], args.relation)
            with args.timeline.open("x", encoding="utf8") as stream:
                stream.write(page)
        elif args.earlier:
            raise ValueError("earlier snapshots require a timeline")
        if args.graphml:
            graph_review.graphml(graph, args.graphml, args.relation)
        return result
    if args.action == "inventory":
        if args.fixture:
            return inventory.fixture(args.fixture)
        if not (args.home or args.workspace or args.files):
            raise ValueError("select --home, --workspace or a file")
        return inventory.inventory(
            args.home,
            args.workspace,
            args.boundary,
            args.exclude,
            args.budget,
            args.cwd,
            load(args.previous) if args.previous else None,
            args.files,
        )
    if args.action == "transcript":
        with args.file.open(encoding="utf-8-sig") as stream:
            if args.playback:
                result = transcript.lifecycle(stream)
                transcript.playback(result, args.playback)
                return result
            if args.minimize:
                target, path = args.minimize
                rows = transcript.minimize(list(stream), int(target))
                with Path(path).open("x", encoding="utf8") as dest:
                    dest.writelines(rows)
                return transcript.analyze(rows)
            report = transcript.analyze(stream)
        if args.svg:
            transcript.diagram(report, args.svg)
        return report
    if args.action == "manifest-diff":
        return catalog_review.history(
            [load(p) for p in args.files], load(args.corpus) if args.corpus else None
        )
    if args.action == "schema-review":
        snapshot = load(args.file)
        report = catalog_review.review(snapshot, args.search)
        if args.examples or args.corpus:
            report.update(
                schema_examples.analyze(
                    snapshot, load(args.corpus) if args.corpus else []
                )
            )
        if args.html:
            with args.html.open("x", encoding="utf8") as stream:
                stream.write(schema_examples.outline(snapshot))
        if args.csv:
            with args.csv.open("x", newline="", encoding="utf8") as stream:
                writer = csv.DictWriter(
                    stream, fieldnames=["tool", "pointer", "type", "depth"]
                )
                writer.writeheader()
                for row in report["fields"]:
                    writer.writerow(
                        {
                            k: "'" + str(v)
                            if str(v).lstrip().startswith(("=", "+", "-", "@"))
                            else v
                            for k, v in row.items()
                        }
                    )
        return report
    raise ValueError("unknown action")


def exit_status(args, result):
    if args.action == "mask" and args.review and not result["passed"]:
        return 1
    if args.action == "review" and not args.glossary:
        if result["errors"]:
            return 2
        if any(not r["passed"] for r in result["regressions"]) or (
            args.gate and result["introduced"]
        ):
            return 1
    if args.action == "deliveries" and not args.example:
        if (
            result["missing"]
            or result.get("contract_changes")
            or result.get("dead_letters")
            or not result.get("order_matches", True)
            or any(r["header_differences"] for r in result.get("received", []))
        ):
            return 1
    if args.action == "plan" and not args.example and result["partial"]:
        return 1
    if args.action == "maintenance" and "current" in result:
        status = result["current"]
        if (
            status["integrity"] != ["ok"]
            or status["future_version"]
            or not status.get("verification", {}).get("valid", True)
        ):
            return 1
    if args.action == "rehearse" and not result["passed"]:
        return 1
    if args.action == "learn" and not result["passed"]:
        return 1
    if args.action == "docs" and (
        result["broken"]
        or result["terminology"]
        or not all(result["verified"].values())
    ):
        return 1
    if args.action == "locks" and args.frozen and result.get("changes"):
        return 1
    if args.action == "schema-review" and any(
        c["errors"] for c in result.get("corpus", [])
    ):
        return 1
    if args.action == "design" and not args.example and result["failures"]:
        return 1
    if args.action == "study" and not args.example and not result["passed"]:
        return 1
    if args.action == "lineage" and not args.example:
        if result["missing"] or result["truncated"]:
            return 2
        if result["failures"]:
            return 1
    return 0


def run(args):
    try:
        origins = console.resolve(args)
        if args.origins:
            print(json.dumps(origins, indent=2))
            return 0
        if args.reproduce:
            print(console.reproduction(args))
            return 0
        if args.out and args.out.exists():
            raise FileExistsError("report already exists")
        if args.progress_log:
            print(f"Starting {args.action}", file=sys.stderr)
        start = time.perf_counter_ns()
        result = execute(args)
        return console.output(args, result, exit_status(args, result), start)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        OverflowError,
        sqlite3.Error,
        ET.ParseError,
    ) as err:
        if args.action in ("design", "locks", "catalog") and type(err) is ValueError:
            print(str(err), file=sys.stderr)
            return 2
        print(
            f"{args.action}: {type(err).__name__}. Check input format and output paths.",
            file=sys.stderr,
        )
        return 2


def register(sub):
    def command(name, help_text):
        parser = sub.add_parser(name, help=help_text, description=help_text)
        parser.set_defaults(func=run, action=name, report_parser=parser)
        console.options(parser)
        parser.add_argument("--out", type=Path, help="create a new JSON report")
        return parser

    lab = command(
        "deliveries",
        "Preview fictional outboxes or exercise a signed dispatcher on loopback",
    )
    lab.add_argument("file", type=Path, nargs="?")
    lab.add_argument("--example", action="store_true")
    lab.add_argument(
        "--profile",
        choices=delivery_lab.FORMATS,
        help="local payload format for --example",
    )
    lab.add_argument("--loopback", action="store_true")
    lab.add_argument("--previous", type=Path)
    lab.add_argument("--select", action="append", default=[])
    lab.add_argument("--queue", type=Path)
    capacity = command(
        "capacity", "Compare local scheduling policies on a saved workload"
    )
    capacity.add_argument("file", type=Path, nargs="?")
    capacity.add_argument("--example", action="store_true")
    planning = command("plan", "Plan and review local RBCO workflow scenarios")
    planning.add_argument("file", type=Path, nargs="?")
    planning.add_argument("--example", action="store_true")
    planning.add_argument("--previous", type=Path)
    planning.add_argument("--html", type=Path)
    maintain = command(
        "maintenance",
        "Check a local archive, dry-run native schema updates or schedule backups",
    )
    maintain.add_argument("file", nargs="?", type=Path)
    maintain.add_argument("--history", type=Path)
    maintain.add_argument("--verify", action="store_true")
    maintain.add_argument("--progress", action="store_true")
    maintain.add_argument("--dry-run", action="store_true")
    maintain.add_argument(
        "--checkpoint",
        action="store_true",
        help="run a passive checkpoint on the live file",
    )
    maintain.add_argument("--backups", type=Path)
    maintain.add_argument("--count", type=int, default=1)
    maintain.add_argument("--interval", type=float, default=60)
    maintain.add_argument("--benchmark", type=int)
    release = command(
        "rehearse",
        "Run offline component checks and compare local timing and allocation baselines",
    )
    release.add_argument("--html", type=Path)
    release.add_argument("--seed", type=int, default=42)
    release.add_argument("--repeats", type=int, default=2)
    release.add_argument("--registry", type=Path)
    release.add_argument("--previous", type=Path)
    release.add_argument("--ratio", type=float, default=1.5)
    lesson = command(
        "learn", "Run fictional gateway exercises inside a disposable folder"
    )
    lesson.add_argument("--lesson", choices=learning.LESSONS)
    lesson.add_argument("--progress-file", type=Path)
    docs = command(
        "docs",
        "Search Markdown, check links and terminology or assemble release fragments",
    )
    docs.add_argument("words", nargs="*")
    docs.add_argument("--root", type=Path)
    docs.add_argument("--fragments", type=Path)
    docs.add_argument("--notes", type=Path)
    docs.add_argument("--verify", action="store_true")
    catalog = command(
        "catalog", "Stage complete tool catalogs and review versioned native pins"
    )
    catalog.add_argument("db", type=Path)
    catalog.add_argument("--server", required=True)
    catalog.add_argument("--stage", type=Path)
    catalog.add_argument("--accept")
    catalog.add_argument("--author")
    catalog.add_argument("--comment")
    catalog.add_argument("--tool")
    catalog.add_argument("--field")
    catalog.add_argument("--rehearse", action="store_true")
    locks = command("locks", "Build and compare portable versioned MCP locks")
    locks.add_argument("files", type=Path, nargs="*")
    locks.add_argument("--base", type=Path)
    locks.add_argument("--write", type=Path)
    locks.add_argument("--root", type=Path)
    locks.add_argument("--platform")
    locks.add_argument("--only", action="append", default=[])
    locks.add_argument("--history", type=Path, action="append", default=[])
    locks.add_argument("--budget", type=int, default=1048576)
    mode = locks.add_mutually_exclusive_group()
    mode.add_argument("--frozen", action="store_true")
    mode.add_argument("--schema", action="store_true")
    mode.add_argument("--merge", type=Path, nargs=2)
    mode.add_argument("--upgrade", action="store_true")
    mode.add_argument("--fixture")
    design = command(
        "design", "Check offline policy drafts and run illustrative decisions"
    )
    design.add_argument("file", type=Path, nargs="?")
    design.add_argument("--example", action="store_true")
    design.add_argument("--editor", type=Path)
    design.add_argument("--format", type=Path)
    design.add_argument("--subject")
    design.add_argument("--at")
    design.add_argument("--offset", type=int, action="append", default=[])
    design.add_argument("--boolean", action="append", default=[])
    study = command(
        "study", "Compare local policy candidates on historical or synthetic tool calls"
    )
    study.add_argument("settings", nargs="?", type=Path)
    study.add_argument("--events", type=Path, help="audit list JSON array")
    study.add_argument("--example", action="store_true")
    study.add_argument("--checkpoint", type=Path)
    study.add_argument("--golden", type=Path)
    study.add_argument("--save-expected", type=Path)
    trend = command(
        "trends",
        "Analyze behavior, compare latency baselines and rehearse thresholds locally",
    )
    trend.add_argument("file", nargs="?", type=Path)
    trend.add_argument("--example", action="store_true")
    trend.add_argument("--previous", type=Path)
    trend.add_argument("--html", type=Path)
    trend.add_argument("--baseline-out", type=Path)
    trend.add_argument("--freeze", action="store_true")
    trend.add_argument("--hours", type=float)
    trend.add_argument("--unit", choices=["s", "ms"], default="ms")
    trend.add_argument("--config", type=Path)
    contract = command(
        "contract",
        "Compare local API definitions, preview requests and generate reference files",
    )
    contract.add_argument("--spec", type=Path, default=contracts.server.OPENAPI_SPEC)
    contract.add_argument("--previous", type=Path)
    contract.add_argument("--html", type=Path)
    contract.add_argument("--types", type=Path)
    contract.add_argument(
        "--coverage", type=Path, help="JSON array of tested METHOD /path strings"
    )
    reviews = command(
        "reviews", "Triage and review requests in a local approval database"
    )
    reviews.add_argument("db", type=Path)
    reviews.add_argument(
        "--training", action="store_true", help="create a new fictional queue"
    )
    reviews.add_argument("--policy", type=Path)
    reviews.add_argument(
        "--change", type=Path, help="apply a reviewed local JSON action"
    )
    reviews.add_argument("--one", action="store_true")
    cases = command("incidents", "Manage local incident records and shift handoffs")
    cases.add_argument("db", type=Path)
    cases.add_argument("--exercise", action="store_true")
    cases.add_argument("--change", type=Path, help="apply one JSON action")
    cases.add_argument(
        "--alerts", type=Path, help="investigate report for creating an incident"
    )
    cases.add_argument("--since", help="ISO timestamp for shift handoff")
    cases.add_argument("--archived", action="store_true")
    cases.add_argument("--search", default="")
    cases.add_argument("--postmortem", nargs=2, metavar=("ID", "NEW_MARKDOWN"))
    flow = command(
        "lineage", "Trace sensitivity categories in a local field transfer history"
    )
    flow.add_argument("file", type=Path, nargs="?")
    flow.add_argument("--example", action="store_true")
    flow.add_argument("--focus", help="trace ancestors of an event ID")
    flow.add_argument("--depth", type=int, default=50)
    flow.add_argument("--label")
    flow.add_argument("--previous", type=Path)
    flow.add_argument("--html", type=Path)
    flow.add_argument("--evidence", type=Path)
    mask = command(
        "mask", "Inspect a JSON artifact and optionally export a masked copy"
    )
    mask.add_argument("file", type=Path, nargs="?")
    mask.add_argument(
        "--review",
        action="store_true",
        help="check synthetic per-channel masking expectations",
    )
    mask.add_argument("--policy", type=Path, help="masking settings JSON")
    mask.add_argument(
        "--demo", action="store_true", help="show synthetic input and masked output"
    )
    mask.add_argument("--export", type=Path, help="create new sanitized JSON file")
    review = command(
        "review", "Review masked config findings against a previous report"
    )
    review.add_argument("files", type=Path, nargs="*")
    review.add_argument(
        "--settings", type=Path, help="owners, notes and dated exceptions JSON"
    )
    review.add_argument(
        "--baseline", type=Path, help="previous report with identical scope"
    )
    review.add_argument("--server")
    review.add_argument("--rule", choices=sorted(scan_review.glossary()))
    review.add_argument(
        "--gate", action="store_true", help="return 1 for new active findings"
    )
    review.add_argument("--glossary", action="store_true")
    compare = command(
        "eval-diff", "Compare chronological evaluation reports by case ID"
    )
    compare.add_argument("files", type=Path, nargs="+")
    inv = command(
        "inventory",
        "Inspect named configs and selected profile roots without launching servers",
    )
    inv.add_argument("files", nargs="*", type=Path)
    inv.add_argument("--home", type=Path, help="relocated user profile root")
    inv.add_argument("--workspace", type=Path)
    inv.add_argument("--boundary", type=Path, help="inclusive ancestor search limit")
    inv.add_argument("--exclude", type=Path, action="append", default=[])
    inv.add_argument(
        "--cwd",
        type=Path,
        action="append",
        default=[],
        help="preview script resolution here",
    )
    inv.add_argument(
        "--budget", type=int, default=4194304, help="maximum aggregate config bytes"
    )
    inv.add_argument(
        "--previous", type=Path, help="compare with an earlier inventory JSON"
    )
    inv.add_argument(
        "--fixture",
        type=Path,
        help="create an empty profile tree in a new folder instead",
    )
    trace = command("transcript", "Inspect a saved MCP JSONL session")
    trace.add_argument("file", type=Path)
    trace.add_argument("--svg", type=Path, help="create sequence diagram")
    trace.add_argument("--minimize", nargs=2, metavar=("LINE", "NEW_JSONL"))
    trace.add_argument(
        "--playback",
        type=Path,
        help="input is a lifecycle log, write HTML timing animation",
    )
    diff = command(
        "manifest-diff",
        "Compare two or more tools/list snapshots in chronological order",
    )
    diff.add_argument("files", nargs="+", type=Path)
    diff.add_argument(
        "--corpus", type=Path, help="identify newly incompatible calls by row index"
    )
    schema = command(
        "schema-review",
        "Inspect fields and common constraints in a tools/list snapshot",
    )
    schema.add_argument("file", type=Path)
    schema.add_argument("--examples", action="store_true")
    schema.add_argument("--corpus", type=Path)
    schema.add_argument("--html", type=Path)
    schema.add_argument(
        "--search", default="", help="filter field rows by tool or pointer"
    )
    schema.add_argument("--csv", type=Path, help="create CSV field inventory")
    storage = command("storage-review", "Inspect a local SQLite snapshot read-only")
    storage.add_argument("file", type=Path)
    storage.add_argument(
        "--baseline", type=Path, help="compare table definitions with another database"
    )
    storage.add_argument(
        "--rehearse", action="store_true", help="test restoring a temporary copy"
    )
    storage.add_argument(
        "--minimum-free", type=int, default=0, help="headroom threshold in bytes"
    )
    audit = command("investigate", "Read an audit archive without initializing tables")
    audit.add_argument("file", type=Path)
    audit.add_argument(
        "--folder", type=Path, help="create a private local investigation folder"
    )
    audit.add_argument("--trace")
    audit.add_argument("--anchor", help="ISO timestamp with timezone")
    audit.add_argument(
        "--neighbors", type=int, help="events on either side of the nearest event"
    )
    audit.add_argument("--gap", type=float, default=60, help="gap threshold in seconds")
    audit.add_argument(
        "--case", type=Path, help="load filters, bookmarks and questions from JSON"
    )
    audit.add_argument(
        "--handoff", type=Path, help="write references and questions only"
    )
    graph = command(
        "explore", "Explore a graph snapshot or the built-in QuantAI example"
    )
    inputs = graph.add_mutually_exclusive_group()
    inputs.add_argument("--file", type=Path, help="SentinelGraph JSON")
    inputs.add_argument("--fixture", type=Path, help="node and edge text file")
    graph.add_argument("--previous", type=Path, help="earlier graph JSON")
    graph.add_argument("--start")
    graph.add_argument("--target")
    graph.add_argument("--hops", type=int, default=1)
    graph.add_argument("--relation", action="append", default=[])
    graph.add_argument(
        "--earlier",
        action="append",
        type=Path,
        default=[],
        help="earlier JSON snapshot in chronological order",
    )
    graph.add_argument(
        "--timeline", type=Path, help="write a self-contained HTML comparison"
    )
    graph.add_argument("--graphml", type=Path, help="export selected relationships")
