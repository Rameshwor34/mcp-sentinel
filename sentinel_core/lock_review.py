"""Portable local lock reports based on the existing mcp.lock digest convention."""

from collections import Counter, defaultdict
from copy import deepcopy
import json
from pathlib import Path, PureWindowsPath
import re

from .catalog_store import digest
from .export_mask import clean
from .inventory import duplicates

SCHEMA = {
    "type": "object",
    "required": ["lockfileVersion", "servers"],
    "properties": {
        "lockfileVersion": {"const": 2},
        "servers": {
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "required": ["digest", "meta"],
                "properties": {
                    "digest": {"type": "string", "pattern": "^sha256:[a-f0-9]{64}$"},
                    "meta": {"type": "object"},
                },
            },
        },
    },
}


def read(path):
    text = path.read_text(encoding="utf-8-sig")
    markers = [
        i
        for i, line in enumerate(text.splitlines(), 1)
        if re.match("^(<<<<<<<|=======|>>>>>>>)", line)
    ]
    if markers:
        raise ValueError("resolve version control conflicts at lines " + str(markers))
    obj = json.loads(text)
    if not isinstance(obj, dict) or next(duplicates(text), None):
        raise ValueError("invalid or duplicate JSON fields")
    return obj


def portable(value, root):
    if (
        root
        and isinstance(value, str)
        and (value == root or value.startswith((root + "/", root + "\\")))
    ):
        return "$ROOT" + value[len(root) :].replace("\\", "/")
    if isinstance(value, list):
        return [portable(item, root) for item in value]
    if isinstance(value, dict):
        return {k: portable(v, root) for k, v in value.items()}
    return value


def build(files, root=None):
    home = str(root.resolve()) if root else None
    sources = defaultdict(list)
    result = {}
    scripts = []
    for file in sorted({f.resolve() for f in files}, key=str):
        data = read(file)
        if not {"servers", "mcpServers"} & data.keys():
            raise ValueError("missing servers")
        for section in ("servers", "mcpServers"):
            for name, entry in data.get(section, {}).items():
                if not isinstance(entry, dict):
                    raise ValueError("invalid entry")
                origin = portable(str(file), home)
                sources[name].append({"file": origin, "section": section})
                if name in result:
                    continue
                values = portable(entry, home)
                launcher = values.get("command")
                args = entry.get("args", [])
                if not isinstance(args, list) or not all(
                    isinstance(v, str) for v in args
                ):
                    raise ValueError("invalid args")
                for i, arg in enumerate(args):
                    if (
                        not arg.endswith((".py", ".sh", ".js", ".mjs", ".ps1"))
                        or PureWindowsPath(arg).drive
                        or ":" in arg
                    ):
                        continue
                    script = (file.parent / arg).resolve()
                    if script.is_relative_to(file.parent) and script.is_file():
                        stat = script.stat()
                        scripts.append(
                            dict(
                                server=name,
                                position=i,
                                bytes=stat.st_size,
                                modified_ns=stat.st_mtime_ns,
                            )
                        )
                meta = dict(
                    transport=entry.get(
                        "transport", "http" if entry.get("url") else "stdio"
                    ),
                    command=clean(launcher)[0],
                    argument_digest=digest(values.get("args", [])),
                    argument_count=len(args),
                    source=origin,
                )
                result[name] = dict(meta=meta, digest="sha256:" + digest(values))
    return (
        dict(lockfileVersion=2, servers=dict(sorted(result.items()))),
        dict(sources),
        scripts,
    )


def upgrade(obj):
    doc = deepcopy(obj)
    version = doc.get("lockfileVersion")
    if version not in (1, 2) or not isinstance(doc.get("servers"), dict):
        raise ValueError("unsupported lock")
    for item in doc["servers"].values():
        if not isinstance(item.get("meta"), dict) or not re.fullmatch(
            "sha256:[a-f0-9]{64}", item.get("digest", "")
        ):
            raise ValueError("invalid digest or meta")
        if version == 1:
            item["source_version"] = 1
    doc["lockfileVersion"] = 2
    return doc


def reconcile(base, left, right):
    absent = object()

    def merge(a, b, c):
        if b == c or a == c:
            return b
        if a == b:
            return c
        if all(isinstance(v, dict) for v in (a, b, c)):
            result = {}
            for key in sorted(a.keys() | b.keys() | c.keys()):
                value = merge(
                    a.get(key, absent), b.get(key, absent), c.get(key, absent)
                )
                if value is not absent:
                    result[key] = value
            return result
        raise ValueError("overlapping lock edits")

    # Keep digests and their metadata together.
    for key in left["servers"].keys() & right["servers"].keys():
        a, b, c = (v["servers"].get(key) for v in (base, left, right))
        if a != b and a != c and b != c:
            raise ValueError("conflicting server changes")
    return merge(base, left, right)


def inspect(
    files, base=None, root=None, only=(), overlay=None, history=(), budget=1048576
):
    lock = upgrade(base) if base else dict(lockfileVersion=2, servers={})
    if overlay:
        lock["servers"].update(deepcopy(lock.get("overlays", {}).get(overlay, {})))
        for key in lock.get("overlay_removed", {}).get(overlay, []):
            lock["servers"].pop(key, None)
    old = lock["servers"]
    proposed, sources, scripts = build(files, root)
    updated = proposed["servers"]
    changes = {}
    for key in sorted(old.keys() | updated.keys()):
        if only and key not in only:
            continue
        a, b = old.get(key), updated.get(key)
        if not a:
            changes[key] = ["introduced"]
        elif not b:
            changes[key] = ["unused"]
        elif a["digest"] != b["digest"]:
            changes[key] = ["digest"] + [
                k
                for k in ("command", "transport", "argument_digest", "argument_count")
                if a["meta"].get(k) != b["meta"].get(k)
            ]
    eligible = set(only) if only else old.keys() | updated.keys()
    if set(eligible) - (old.keys() | updated.keys()):
        raise ValueError("unknown selected entry")
    merged = deepcopy(old)
    for key in sorted(eligible):
        if key in updated:
            before = old.get(key, {})
            value = updated[key]
            merged[key] = {
                **before,
                **value,
                "meta": {**before.get("meta", {}), **value["meta"]},
            }
        else:
            merged.pop(key, None)
    if overlay:
        lock = upgrade(base) if base else dict(lockfileVersion=2, servers={})
        lock.setdefault("overlays", {})[overlay] = {
            k: v for k, v in merged.items() if lock["servers"].get(k) != v
        }
        lock.setdefault("overlay_removed", {})[overlay] = sorted(
            lock["servers"].keys() - merged.keys()
        )
    else:
        lock["servers"] = merged
    size = len(json.dumps(lock, indent=2).encode())
    _, mask = clean(lock)
    first = {}
    for i, item in enumerate(history):
        for name in item["servers"]:
            first.setdefault(name, i + 1)
    result = dict(
        changes=changes,
        sources=sources,
        unused=sorted(old.keys() - updated.keys()),
        first_seen=first,
        scripts=scripts,
        dependencies=Counter(
            item["meta"]["command"] or "(remote)" for item in updated.values()
        ),
        bytes=size,
        over_budget=size > budget,
        masked_categories=mask["counts"],
        deterministic=build(list(reversed(files)), root)[0] == proposed,
    )
    return result, lock


def fixture(lock, name):
    item = upgrade(lock)["servers"][name]
    meta = item["meta"]
    safe = {
        "transport": "stdio" if meta.get("transport") == "stdio" else "remote",
        "command": "fixture" if meta.get("command") else None,
    }
    return dict(
        lockfileVersion=2,
        servers={"demo": {"meta": safe, "digest": "sha256:" + digest(safe)}},
    )
