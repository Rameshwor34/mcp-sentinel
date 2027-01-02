"""Explicit, journaled migration for local JSON MCP profiles."""

import codecs
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

from .inventory import duplicates, pointer

VERSION = "1"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    text = raw.decode("utf-8-sig")
    obj = json.loads(text)
    if not isinstance(obj, dict) or next(duplicates(text), None):
        raise ValueError("expected a JSON object without duplicate keys")
    return obj


def encode(obj, original):
    text = original.decode("utf-8-sig")
    match = re.search(r'\n([ \t]+)"', text)
    indent = match[1] if match else (0 if "\n" in text else None)
    result = json.dumps(obj, indent=indent, ensure_ascii=False, allow_nan=False)
    if text.endswith("\n"):
        result += "\n"
    if "\r\n" in text:
        result = result.replace("\n", "\r\n")
    raw = result.encode("utf-8-sig" if original.startswith(codecs.BOM_UTF8) else "utf8")
    if decode(raw) != obj:
        raise ValueError("serialization mismatch")
    return raw


def wrapped(name, entry, interpreter):
    if not interpreter.is_file() or not os.access(interpreter, os.X_OK):
        raise ValueError("interpreter missing or not executable")
    cmd, args = entry["command"], entry.get("args", [])
    if not isinstance(cmd, str) or not cmd or not isinstance(args, list):
        raise ValueError("expected command and argument list")
    if not all(isinstance(v, str) and "\x00" not in v for v in [cmd, *args, name]):
        raise ValueError("invalid launch arguments")
    if not isinstance(entry.get("env", {}), dict):
        raise ValueError("invalid environment")
    argv = [
        "-m",
        "cli.main",
        "proxy",
        "--wrapper-version",
        VERSION,
        "--server-id=" + name,
        "--",
        cmd,
        *args,
    ]
    result = dict(entry, command=str(interpreter.absolute()), args=argv)
    restored = json.loads(json.dumps(result))
    if restored["args"][7:] != [cmd, *args] or restored.get("env") != entry.get("env"):
        raise ValueError("launch parity check failed")
    return result


def write_new(path, data):
    with os.fdopen(
        os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        ),
        "wb",
    ) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def replace(path, expected, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".sentinel-stage-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if (
            Path(tmp).read_bytes() != data
            or path.is_symlink()
            or path.read_bytes() != expected
        ):
            raise ValueError("file changed during review")
        os.chmod(tmp, stat.S_IMODE(path.stat().st_mode))
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def plan(path, names, python, restore=None):
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("select a regular unlinked config")
    before = path.read_bytes()
    data = decode(before)
    actions, conflicts, records = [], [], []
    if restore:
        if restore["path"] != str(path):
            raise ValueError("journal path mismatch")
        for item in restore["entries"]:
            section, name = item["section"], item["name"]
            if names and name not in names:
                continue
            if section not in ("servers", "mcpServers"):
                raise ValueError("unknown section")
            current = data.get(section, {}).get(name)
            if current == item["before"]:
                continue
            if current != item["after"]:
                expected = item["after"]
                fields = (
                    sorted(
                        k
                        for k in current.keys() | expected.keys()
                        if k not in current
                        or k not in expected
                        or current[k] != expected[k]
                    )
                    if isinstance(current, dict)
                    else ["entry"]
                )
                conflicts.append(dict(name=name, changed_fields=fields))
                continue
            records.append(
                dict(section=section, name=name, before=current, after=item["before"])
            )
            data[section][name] = item["before"]
            actions.append(dict(name=name, action="restore"))
    else:
        if not {"servers", "mcpServers"}.intersection(data):
            raise ValueError("missing server map")
        for section in ("servers", "mcpServers"):
            for name, entry in data.get(section, {}).items():
                if names and name not in names:
                    continue
                if not isinstance(entry, dict):
                    raise ValueError("invalid server")
                info = dict(name=name, pointer="/" + section + "/" + pointer(name))
                if "command" not in entry:
                    actions.append(dict(info, action="skip remote"))
                    continue
                args = entry.get("args", [])
                count = sum(
                    args[i : i + 2] == ["cli.main", "proxy"] for i in range(len(args))
                )
                if count or (
                    Path(entry["command"]).stem.lower() == "sentinel"
                    and "proxy" in args
                ):
                    actions.append(
                        dict(
                            info,
                            action="already wrapped",
                            depth=max(count, 1),
                            current=args[:5]
                            == [
                                "-m",
                                "cli.main",
                                "proxy",
                                "--wrapper-version",
                                VERSION,
                            ],
                        )
                    )
                    continue
                new = wrapped(name, entry, python)
                data[section][name] = new
                records.append(
                    dict(section=section, name=name, before=entry, after=new)
                )
                actions.append(
                    dict(
                        info,
                        action="wrap",
                        argument_count=len(args),
                        environment=sorted(entry.get("env", {})),
                        version=VERSION,
                    )
                )
    after = encode(data, before) if records else before
    summary = dict(
        path=str(path),
        actions=actions,
        conflicts=conflicts,
        original=digest(before),
        proposed=digest(after),
    )
    return summary, before, after, records


def migrate(
    files,
    *,
    names=(),
    python=Path(sys.executable),
    journal=None,
    restore=None,
    stage=None,
    apply=False,
    previous=None,
    keep=5,
):
    paths = [p.absolute() for p in files]
    if len(set(p.resolve() for p in paths)) != len(paths) or keep < 1:
        raise ValueError("duplicate files or invalid backup retention")
    if apply and (stage or not journal or not previous):
        raise ValueError("apply requires journal and previous preview")
    if restore and len(paths) != 1:
        raise ValueError("restore one config per run")
    saved = decode(restore.read_bytes()) if restore else None
    plans = [plan(p, names, python, saved) for p in paths]
    summaries = [item[0] for item in plans]
    if names and not restore:
        found = {a["name"] for s in summaries for a in s["actions"]}
        if set(names) - found:
            raise ValueError("requested server not found")
    if (stage or apply) and any(s["conflicts"] for s in summaries):
        raise ValueError("resolve restore conflicts first")
    if stage:
        if len({p.name.casefold() for p in paths}) != len(paths):
            raise ValueError("staging filename collision")
        stage.mkdir(mode=0o700, parents=True, exist_ok=False)
        for path, (_, _, after, _) in zip(paths, plans):
            write_new(stage / path.name, after)
    receipt = {"files": summaries, "mode": "stage" if stage else "preview"}
    if journal and journal.exists():
        receipt["unfinished"] = [p.name for p in journal.glob("*.pending")]
    if not apply:
        return receipt
    if previous.get("mode") != "preview" or previous["files"] != summaries:
        raise ValueError("preview no longer matches")
    journal.mkdir(mode=0o700, parents=True, exist_ok=True)
    if journal.is_symlink() or receipt.get("unfinished"):
        raise ValueError("review unfinished journal first")
    receipt.update(mode="applied", backups=[])
    for path, (summary, before, after, records) in zip(paths, plans):
        if before == after:
            continue
        key = digest(str(path).encode())
        target = journal / f"{key}-{time.time_ns()}.pending"
        backup = target.with_suffix(".json")
        write_new(
            target,
            json.dumps(
                dict(
                    path=str(path),
                    entries=records,
                    original=summary["original"],
                    proposed=summary["proposed"],
                )
            ).encode(),
        )
        replace(path, before, after)
        target.rename(backup)
        receipt["backups"].append(str(backup))
        for old in sorted(journal.glob(key + "-*.json"), reverse=True)[keep:]:
            if re.fullmatch(key + r"-\d+\.json", old.name) and not old.is_symlink():
                old.unlink()
    return receipt


def launch_check():
    """Only run our bundled synthetic echo program, never a user's configured server."""
    with tempfile.TemporaryDirectory() as folder:
        env = dict(os.environ, MCP_SENTINEL_DB=str(Path(folder) / "fixture.db"))
        entry = wrapped(
            "echo",
            {
                "command": sys.executable,
                "args": [
                    "-c",
                    "import json,sys; m=json.loads(input()); print(json.dumps(dict(jsonrpc='2.0',id=m['id'],result=sys.argv[1:])))",
                    "two words",
                    '"quoted"',
                ],
            },
            Path(sys.executable),
        )
        request = json.dumps(dict(jsonrpc="2.0", id=1, method="ping"))
        run = subprocess.run(
            [entry["command"], *entry["args"]],
            input=request + "\n",
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        if run.returncode or json.loads(run.stdout)["result"] != [
            "two words",
            '"quoted"',
        ]:
            raise ValueError("echo failed")
        return {"echo": "passed"}


def recover(config, pending, *, finalize=False):
    """Reconcile one trusted journal against a named config without editing it."""
    path = config.absolute()
    key = digest(str(path).encode())
    if (
        not re.fullmatch(key + r"-\d+\.pending", pending.name)
        or pending.is_symlink()
        or path.is_symlink()
        or not path.is_file()
        or not pending.is_file()
    ):
        raise ValueError("expected a matching config and pending journal")
    raw = pending.read_bytes()
    record = decode(raw)
    if record["path"] != str(path) or not record["entries"]:
        raise ValueError("journal does not match selected file")
    current = path.read_bytes()
    observed = digest(current)
    status = "conflict"
    if observed == record["proposed"]:
        status = "applied"
    elif observed == record["original"]:
        status = "unchanged"
    result = dict(path=str(path), status=status, finalized=False)
    if status == "conflict":
        if finalize:
            raise ValueError("config differs from both journal states")
        return result
    obj = decode(current)
    side = "after" if status == "applied" else "before"
    for entry in record["entries"]:
        if obj[entry["section"]][entry["name"]] != entry[side]:
            raise ValueError("inconsistent journal")
    dest = pending.with_suffix(".json" if status == "applied" else ".cancelled")
    result["archive"] = str(dest)
    if finalize:
        if pending.read_bytes() != raw or path.read_bytes() != current:
            raise ValueError("journal or config changed")
        # Both paths are in the same private journal directory. Never overwrite an archive.
        if dest.exists():
            if dest.is_symlink() or not pending.samefile(dest):
                raise ValueError("archive already exists")
        else:
            os.link(pending, dest)
        pending.unlink()
        result["finalized"] = True
    return result
