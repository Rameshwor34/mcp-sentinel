"""Offline MCP config gate. Work only with Git index objects, including partial staging."""

import json
from pathlib import PurePosixPath
import re
import subprocess
from urllib.parse import urlsplit

from sentinel_core.dlp import SECRET_PATTERNS
from sentinel_core.models import ServerConfig, ToolManifest
from sentinel_core.scanner import inspect_tool_manifest, scan_server_config

CONFIGS = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json"}
MANIFESTS = {"mcp-manifest.json", "mcp-tools.json"}
MAX_BYTES = 2 * 1024 * 1024


def git(*args):
    return subprocess.run(
        ["git", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=True,
    ).stdout


def unique(pairs):
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("Duplicate JSON fields")
    return obj


def reject_constant(value):
    raise ValueError("Invalid number")


def findings(data, manifest=False):
    """Expose only fixed rule names. Never render scanner evidence or config text."""
    obj = json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=unique,
        parse_constant=reject_constant,
    )
    if not isinstance(obj, dict):
        raise ValueError("Expected an object")
    rules = set()
    serialized = json.dumps(obj, ensure_ascii=False, allow_nan=False)
    serialized.encode("utf-8")
    for name, pattern in SECRET_PATTERNS:
        if name != "EMAIL" and pattern.search(serialized):
            rules.add("CONFIG_SECRET_" + name)
    if manifest:
        tools = obj.get("result", obj).get("tools")
        if not isinstance(tools, list):
            raise ValueError("Expected tools")
        names = set()
        for tool in tools:
            name = tool["name"]
            schema = tool.get("inputSchema", {})
            description = tool.get("description", "")
            if (
                not isinstance(name, str)
                or not name.strip()
                or not isinstance(schema, dict)
                or not isinstance(description, str)
            ):
                raise ValueError("Invalid tool")
            if name in names:
                rules.add("DUPLICATE_TOOL")
            names.add(name)
            config = ToolManifest("index", name, description, schema)
            rules.update(
                f.rule_id
                for f in inspect_tool_manifest(config)
                if f.severity.value in {"HIGH", "CRITICAL"}
            )
        return rules
    groups = [obj[key] for key in ("mcpServers", "servers") if key in obj]
    if not groups or not all(isinstance(group, dict) for group in groups):
        raise ValueError("Expected server definitions")
    for group in groups:
        for name, spec in group.items():
            url = spec.get("url")
            command = spec.get("command")
            args = spec.get("args", [])
            env = spec.get("env", {})
            if (
                bool(command) == bool(url)
                or not isinstance(command or url, str)
                or not (command or url).strip()
                or not isinstance(args, list)
                or not all(isinstance(a, str) for a in args)
                or not isinstance(env, dict)
                or not all(isinstance(v, str) for v in env.values())
            ):
                raise ValueError("Invalid configuration")
            if url:
                if url.strip() != url or any(ord(ch) < 32 for ch in url):
                    raise ValueError("Invalid server URL")
                target = urlsplit(url)
                if not target.hostname or target.scheme not in {"http", "https"}:
                    raise ValueError("Invalid server URL")
                if target.username is not None:
                    rules.add("CONFIG_URL_CREDENTIALS")
            if command:
                binary = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
                if binary in {"npx", "npx.cmd", "npx.exe"}:
                    package = next((arg for arg in args if not arg.startswith("-")), "")
                    if not re.fullmatch(
                        r"(?:@[\w.-]+/)?[\w.-]+@\d+\.\d+\.\d+(?:-[\w.-]+)?", package
                    ):
                        rules.add("CONFIG_UNPINNED_NPX")
            cfg = ServerConfig(
                name, "index", "", "http" if url else "stdio", command, args, url, env
            )
            rules.update(
                f.rule_id
                for f in scan_server_config(cfg)
                if f.severity.value in {"HIGH", "CRITICAL"}
            )
    return rules


def check(staged=False):
    changed = None
    if staged:
        changed = set(
            git(
                "diff",
                "--cached",
                "--no-renames",
                "--name-only",
                "--diff-filter=ACMTU",
                "-z",
                "--",
                ":/",
            ).split(b"\0")
        )
    results = []
    for record in git("ls-files", "--full-name", "--stage", "-z", "--", ":/").split(
        b"\0"
    ):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        if changed is not None and path not in changed:
            continue
        relative = path.decode("utf8", "surrogateescape")
        name = PurePosixPath(relative).name.lower()
        if name not in CONFIGS | MANIFESTS:
            continue
        mode, oid, stage = meta.decode("ascii").split()
        if mode not in {"100644", "100755"} or stage != "0":
            rules = {"UNSAFE_INDEX_ENTRY"}
        elif int(git("cat-file", "-s", oid)) > MAX_BYTES:
            rules = {"FILE_TOO_LARGE"}
        else:
            data = git("cat-file", "blob", oid)
            try:
                rules = findings(data, name in MANIFESTS)
            except (
                TypeError,
                ValueError,
                AttributeError,
                KeyError,
                RecursionError,
                OverflowError,
            ):
                rules = {"INVALID_MCP_JSON"}
        results.append(dict(path=relative, rules=sorted(rules)))
    return results


def run(args):
    try:
        rows = check(args.staged)
    except (OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"error": "Git index unavailable"}))
        return 2
    blocked = [r for r in rows if r["rules"]]
    print(
        json.dumps(
            dict(checked=len(rows), blocked=blocked), ensure_ascii=True, indent=2
        )
    )
    return int(bool(blocked))


def register(sub):
    parser = sub.add_parser(
        "repo-check", help="Scan MCP JSON in the Git index without launching tools"
    )
    parser.add_argument("--staged", action="store_true", help="Only staged changes")
    parser.set_defaults(func=run)
