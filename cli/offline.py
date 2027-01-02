"""Offline, read-only inspection commands with optional new output files."""
import csv
import json
import sys
from pathlib import Path

from sentinel_core import catalog_review, inventory, transcript


def load(path):
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream)


def execute(args):
    if args.action == "inventory":
        if args.fixture:
            return inventory.fixture(args.fixture)
        if not (args.home or args.workspace or args.files):
            raise ValueError("select --home, --workspace or a file")
        return inventory.inventory(args.home, args.workspace, args.boundary, args.exclude,
                                   args.budget, args.cwd, load(args.previous) if args.previous else None,
                                   args.files)
    if args.action == "transcript":
        with args.file.open(encoding="utf-8-sig") as stream:
            report = transcript.analyze(stream)
        if args.svg:
            transcript.diagram(report, args.svg)
        return report
    if args.action == "manifest-diff":
        return catalog_review.history([load(p) for p in args.files])
    if args.action == "schema-review":
        report = catalog_review.review(load(args.file), args.search)
        if args.csv:
            with args.csv.open("x", newline="", encoding="utf8") as stream:
                writer = csv.DictWriter(stream, fieldnames=["tool","pointer","type","depth"])
                writer.writeheader()
                for row in report["fields"]:
                    writer.writerow({k: "'" + str(v) if str(v).lstrip().startswith(("=", "+", "-", "@"))
                                     else v for k,v in row.items()})
        return report
    raise ValueError("unknown action")


def run(args):
    try:
        data = json.dumps(execute(args), indent=2, allow_nan=False)
        if args.out:
            with args.out.open("x", encoding="utf8") as stream:
                stream.write(data + "\n")
        else:
            print(data)
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError) as err:
        print(f"{args.action}: {type(err).__name__}. Check input format and output paths.", file=sys.stderr)
        return 2


def register(sub):
    def command(name, help_text):
        parser = sub.add_parser(name, help=help_text, description=help_text)
        parser.set_defaults(func=run, action=name)
        parser.add_argument("--out", type=Path, help="create a new JSON report")
        return parser

    inv = command("inventory", "Inspect named configs and selected profile roots without launching servers")
    inv.add_argument("files", nargs="*", type=Path)
    inv.add_argument("--home", type=Path, help="relocated user profile root")
    inv.add_argument("--workspace", type=Path)
    inv.add_argument("--boundary", type=Path, help="inclusive ancestor search limit")
    inv.add_argument("--exclude", type=Path, action="append", default=[])
    inv.add_argument("--cwd", type=Path, action="append", default=[], help="preview script resolution here")
    inv.add_argument("--budget", type=int, default=4194304, help="maximum aggregate config bytes")
    inv.add_argument("--previous", type=Path, help="compare with an earlier inventory JSON")
    inv.add_argument("--fixture", type=Path, help="create an empty profile tree in a new folder instead")
    trace = command("transcript", "Inspect a saved MCP JSONL session")
    trace.add_argument("file", type=Path)
    trace.add_argument("--svg", type=Path, help="create sequence diagram")
    diff = command("manifest-diff", "Compare two or more tools/list snapshots in chronological order")
    diff.add_argument("files", nargs="+", type=Path)
    schema = command("schema-review", "Inspect fields and common constraints in a tools/list snapshot")
    schema.add_argument("file", type=Path)
    schema.add_argument("--search", default="", help="filter field rows by tool or pointer")
    schema.add_argument("--csv", type=Path, help="create CSV field inventory")
