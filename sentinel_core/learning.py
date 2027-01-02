"""Self-contained exercises and offline documentation checks."""

from collections import defaultdict
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import unquote, urlsplit

from . import catalog_review, graph_review, inventory, workbench
from .archive_review import investigate
from .audit import AuditLedger
from .gateway import SentinelGatewayProcessor
from .models import utc_now_iso
from .pinning import ManifestPinStore
from .server import OPENAPI_SPEC

LESSONS = ("discovery", "manifest", "policy", "audit", "graph")
SAFE = {
    "mask --demo",
    "lineage --example",
    "design --example",
    "trends --example",
    "capacity --example",
    "plan --example",
    "deliveries --example",
    "study --example",
    "review --glossary",
}


def exercise(name, root):
    if name == "discovery":
        home = root / "profile"
        inventory.fixture(home)
        path = home / ".mcp.json"
        path.write_text(
            json.dumps(
                {"mcpServers": {"notes": {"command": "python", "args": ["notes.py"]}}}
            )
        )
        report = inventory.inventory(workspace=home)
        row = next(row for row in report["diary"] if row["status"] == "ok")
        missing = row["entries"][0]["scripts"][0]["missing"]
        return dict(
            pass_check=missing,
            lesson="Identify the missing notes.py launcher without starting it.",
            observed=missing,
        )
    if name == "manifest":

        def tool(keys):
            return {
                "tools": [
                    dict(
                        name="lookup", inputSchema={"type": "object", "required": keys}
                    )
                ]
            }

        result = catalog_review.delta(tool(["id"]), tool(["id", "region"]))
        return dict(
            pass_check=bool(result["changed"]),
            lesson="An existing caller must now supply region.",
            diff=result,
        )
    if name == "policy":
        path = root / "design.json"
        path.write_text(json.dumps(workbench.template()))
        result = workbench.analyze(path, boolean=["tainted"])
        return dict(
            pass_check=not result["failures"],
            lesson="Compare a routine call with a transfer above the cap.",
            cases=result["cases"],
        )
    if name == "audit":
        path = root / "ledger.db"
        audit = AuditLedger(path)
        processor = SentinelGatewayProcessor(
            "local", audit=audit, pin_store=ManifestPinStore(path)
        )
        for i, filename in enumerate(("notes.txt", ".env")):
            processor.process_client_message(
                dict(
                    id=i,
                    jsonrpc="2.0",
                    method="tools/call",
                    params=dict(name="read_file", arguments={"path": filename}),
                )
            )
        report = investigate(path)
        return dict(
            pass_check=bool(report["decisions"]["DENY"] and audit.verify_chain().valid),
            lesson="Find the blocked request and read its rule ID. No files were opened by the fictional tool.",
            timeline=report["rows"],
        )
    if name == "graph":
        graph = graph_review.fixture(
            "node caller Agent\nnode viewer Tool\nnode source DataSource\nedge caller invokes viewer\nedge viewer reads source"
        )
        report = graph_review.explore(graph, start="caller", target="source")
        return dict(
            pass_check=bool(report["routes"]),
            lesson="Read edges from caller through viewer to data source.",
            routes=report["routes"],
        )
    raise ValueError("unknown exercise")


def sandbox(lesson=None, progress=None):
    prior = (
        json.loads(progress.read_text(encoding="utf8"))
        if progress and progress.exists()
        else {}
    )
    if not isinstance(prior, dict) or prior.keys() - set(LESSONS):
        raise ValueError("invalid learning file")
    names = [lesson] if lesson else [k for k in LESSONS if k not in prior]
    with tempfile.TemporaryDirectory() as folder:
        report = {name: exercise(name, Path(folder)) for name in names}
    if progress:
        from .migration import write_new, replace

        for name, row in report.items():
            if row["pass_check"]:
                prior[name] = utc_now_iso()
        encoded = json.dumps(prior, indent=2).encode()
        if progress.exists():
            original = progress.read_bytes()
            if not json.loads(original).keys() <= set(LESSONS):
                raise ValueError("invalid progress file")
            replace(progress, original, encoded)
        else:
            write_new(progress, encoded)
    return dict(
        exercises=report,
        completed=prior,
        removed=not Path(folder).exists(),
        passed=all(r["pass_check"] for r in report.values()),
    )


def check_docs(root=None, query=(), fragments=None, verify=False):
    root = (root or OPENAPI_SPEC.parent).resolve(strict=True)
    files = sorted(p for p in root.rglob("*.md") if p.resolve().is_relative_to(root))
    if not files:
        raise ValueError("no documentation")
    index = defaultdict(set)
    lines = {}
    broken, terms, snippets = [], [], []
    for file in files:
        path = file.relative_to(root).as_posix()
        text = file.read_text(encoding="utf-8-sig")
        in_code = False
        for number, line in enumerate(text.splitlines(), 1):
            ref = path + "#L" + str(number)
            lines[ref] = line
            for word in set(re.findall(r"[\w-]+", line.casefold())):
                index[word].add(ref)
            if line.startswith("\x60\x60\x60"):
                in_code = not in_code
                continue
            if in_code:
                if (
                    verify
                    and line.startswith("python -m cli.main ")
                    and line[19:] in SAFE
                ):
                    snippets.append(line[19:])
                continue
            for link in re.findall(r"\]\(([^)]+)\)", line):
                parsed = urlsplit(link)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                target = (file.parent / unquote(parsed.path)).resolve()
                if not target.is_relative_to(root.parent) or not target.exists():
                    broken.append(dict(location=ref, target=link))
            for bad, good in (
                ("MCP-Sentinal", "MCP Sentinel"),
                ("MCP Sentinal", "MCP Sentinel"),
                ("RCBO", "RBCO"),
                ("JsonRPC", "JSON-RPC"),
            ):
                if bad in line:
                    terms.append(dict(location=ref, found=bad, suggest=good))
    matches = (
        set.intersection(*(index[k.casefold()] for k in query)) if query else set()
    )
    verified = {}
    if verify:
        from cli.main import main

        with tempfile.TemporaryDirectory() as folder:
            for i, command in enumerate(sorted(set(snippets))):
                dest = Path(folder) / str(i)
                with redirect_stdout(StringIO()):
                    code = main([*command.split(), "--out", str(dest)])
                verified[command] = code == 0 and isinstance(
                    json.loads(dest.read_text(encoding="utf8")), dict
                )
    notes = []
    if fragments:
        groups = defaultdict(list)
        for path in sorted(fragments.glob("*.md")):
            if path.is_symlink():
                continue
            groups[path.stem.split(".")[0]].append(
                path.read_text(encoding="utf8").strip()
            )
        for name, entries in groups.items():
            notes.extend(["## " + name, "", *["- " + entry for entry in entries], ""])
    return dict(
        documents=len(files),
        keywords=len(index),
        broken=broken,
        terminology=terms,
        matches=[dict(location=k, line=lines[k]) for k in sorted(matches)],
        verified=verified,
        release_notes="\n".join(notes),
    )
