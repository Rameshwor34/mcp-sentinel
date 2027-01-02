"""Local discovery with a bounded read budget. Never execute configured commands."""

import json
import os
import re
import unicodedata
from collections import defaultdict
from pathlib import Path, PureWindowsPath

CONFIGS = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
HOME = (
    ".claude.json",
    ".claude/settings.json",
    ".cursor/mcp.json",
    ".config/Claude/claude_desktop_config.json",
    "AppData/Roaming/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
)


def pointer(key):
    return key.replace("~", "~0").replace("/", "~1")


def duplicates(source):
    """Track keys per object after the JSON parser has validated syntax."""
    stack = []
    line = 1
    offset = 0
    for match in re.finditer(r'"(?:[^"\\]|\\.)*"|[{}]', source):
        line += source.count("\n", offset, match.start())
        offset = match.start()
        token = match.group()
        if token == "{":
            stack.append({})
        elif token == "}":
            stack.pop()
        elif stack and re.compile(r"\s*:").match(source, match.end()):
            key = json.loads(token)
            if key in stack[-1]:
                yield {"first": stack[-1][key], "duplicate": line}
            else:
                stack[-1][key] = line


def inspect_entry(name, spec, root, workdirs):
    if not isinstance(spec, dict):
        return {"name": name, "invalid": True}
    command = spec.get("command")
    args = spec.get("args", [])
    env = spec.get("env", {})
    if not isinstance(args, list) or not isinstance(env, dict):
        return {"name": name, "invalid": True}
    refs = set(re.findall(r"\$\{(?:env:)?([A-Za-z_]\w*)\}", json.dumps(spec)))
    row = {
        "name": name,
        "environment": sorted(refs | set(env)),
        "missing_environment": sorted(refs - os.environ.keys()),
        "invisible": [
            {
                "index": i,
                "code": f"U+{ord(c):04X}",
                "name": unicodedata.name(c, "unnamed"),
            }
            for i, c in enumerate(name)
            if unicodedata.category(c) in ("Cf", "Cc")
        ],
    }
    paths = [v for v in [command, *args] if isinstance(v, str)]
    row["home_specific"] = any(
        re.match(r"(?i)^(?:[a-z]:[/\\]users[/\\]|/home/|/users/)", v) for v in paths
    )
    row["scripts"] = []
    for i, value in enumerate(paths):
        if (
            not value.lower().endswith((".py", ".js", ".mjs", ".sh", ".ps1"))
            or ":" in value
            or PureWindowsPath(value).drive
            or value.startswith(("/", "\\", "-"))
            or "\x00" in value
        ):
            continue
        for base in workdirs or [root]:
            path = base / value
            row["scripts"].append(
                {
                    "position": i,
                    "base": str(base),
                    "path": str(path),
                    "missing": not path.is_file(),
                }
            )
    if isinstance(command, str) and re.fullmatch(r"[\w.-]+", command):
        extensions = {""} | set(os.environ.get("PATHEXT", "").split(";"))
        row["launchers"] = sorted(
            {
                str(Path(folder) / (command + ext))
                for folder in os.get_exec_path()
                if folder and not folder.startswith("\\\\")
                for ext in extensions
                if (Path(folder) / (command + ext)).is_file()
            }
        )
    return row


def inventory(
    home=None,
    workspace=None,
    boundary=None,
    exclude=(),
    budget=4_194_304,
    workdirs=(),
    previous=None,
    files=(),
):
    if budget < 0:
        raise ValueError("budget must be nonnegative")
    candidates = list(files)
    if home:
        candidates.extend(home / item for item in HOME)
        for folder in (
            "AppData/Roaming/Code/User/profiles",
            ".config/Code/User/profiles",
            "Library/Application Support/Code/User/profiles",
        ):
            candidates.extend(sorted((home / folder).glob("*/mcp.json")))
    if workspace:
        current = workspace.resolve()
        stop = boundary.resolve() if boundary else current
        if not current.is_relative_to(stop):
            raise ValueError("workspace must be inside boundary")
        while True:
            candidates.extend(current / item for item in CONFIGS)
            if current == stop:
                break
            current = current.parent
    elif boundary:
        raise ValueError("boundary requires workspace")
    skipped = [p.resolve() for p in exclude]
    seen = {}
    diary = []
    names = defaultdict(set)
    used = 0
    for path in dict.fromkeys(candidates):
        row = {"path": str(path.absolute())}
        diary.append(row)
        try:
            real = path.resolve()
            if any(real.is_relative_to(folder) for folder in skipped):
                row["status"] = "excluded"
                continue
            if not real.is_file():
                row["status"] = "missing"
                continue
            stat = real.stat()
            identity = (stat.st_dev, stat.st_ino) if stat.st_ino else real
            if identity in seen:
                row.update(status="alias", target=seen[identity])
                continue
            seen[identity] = row["path"]
            row.update(modified_ns=stat.st_mtime_ns, profile=path.parent.name)
            if stat.st_size > budget - used:
                row["status"] = "budget"
                continue
            with real.open("rb") as stream:
                raw = stream.read(min(stat.st_size + 1, budget - used))
                used += len(raw)
                if (
                    stream.tell() != stat.st_size
                    or os.fstat(stream.fileno()).st_size != stat.st_size
                ):
                    row["status"] = "changed"
                    continue
            row["utf8_bom"] = raw.startswith(b"\xef\xbb\xbf")
            source = raw.decode("utf-8-sig")
            obj = json.loads(source)
            row["duplicates"] = list(duplicates(source))
            if not isinstance(obj, dict):
                row["status"] = "invalid-root"
                continue
            keys = [k for k in ("servers", "mcpServers") if k in obj]
            if not keys:
                row.update(
                    status="unknown",
                    possible_keys=[k for k in obj if "server" in k.lower()],
                )
                continue
            if any(not isinstance(obj[k], dict) for k in keys):
                row["status"] = "invalid-map"
                continue
            entries = []
            for key in keys:
                for name, spec in obj[key].items():
                    entry = inspect_entry(name, spec, real.parent, workdirs)
                    entry["pointer"] = "/" + key + "/" + pointer(name)
                    entries.append(entry)
                    names[name.casefold()].add(name)
            row.update(status="ok" if entries else "empty", entries=entries)
        except UnicodeDecodeError as err:
            row.update(status="encoding", byte=err.start, reason=err.reason)
        except json.JSONDecodeError as err:
            row.update(status="syntax", line=err.lineno, column=err.colno)
        except (OSError, RuntimeError, ValueError, RecursionError) as err:
            row.update(status="error", reason=type(err).__name__)
    diary.sort(key=lambda item: -item.get("modified_ns", -1))
    present = [item["path"] for item in diary if "modified_ns" in item]
    report = {
        "diary": diary,
        "bytes_read": used,
        "present": present,
        "case_collisions": [
            sorted(group) for group in names.values() if len(group) > 1
        ],
    }
    if previous is not None:
        before = set(previous["present"])
        report.update(
            appeared=sorted(set(present) - before),
            disappeared=sorted(before - set(present)),
        )
    return report


def fixture(root):
    root.mkdir(parents=True, exist_ok=False)
    for item in (*HOME, *CONFIGS, ".config/Code/User/profiles/demo/mcp.json"):
        path = root / item
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"mcpServers": {}}\n', encoding="utf8")
    return inventory(root, root)
