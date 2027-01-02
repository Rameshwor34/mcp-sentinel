"""Local command discovery, named display profiles and report formatting."""

import argparse
import difflib
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import textwrap
import time

from sentinel_core.server import OPENAPI_SPEC, WEB_INDEX, DEFAULT_SUITE

EXAMPLES = {
    "inventory": "--workspace .",
    "review": "--glossary",
    "capacity": "--example",
    "design": "--example",
    "mask": "--demo",
    "plan": "--example",
    "deliveries": "--example",
    "lineage": "--example",
    "trends": "--example",
    "study": "--example",
    "locks": "--schema",
    "maintenance": "--benchmark 10",
    "contract": "--fields version digest",
    "explore": "--start agent:quant_alpha",
    "scan": "--config - --json",
    "eval": "--json --profile",
    "migrate": "--echo",
    "transcript": "session.jsonl",
    "investigate": "archive.db",
    "storage-review": "archive.db --rehearse",
    "manifest-diff": "old.json new.json",
    "schema-review": "tools.json --examples",
    "catalog": "trial.db --server local",
    "reviews": "training.db --training",
    "incidents": "cases.db --exercise",
    "eval-diff": "run1.json run2.json",
    "graph": "",
    "audit": "verify",
}
DEFAULTS = dict(
    plain=False,
    quiet=False,
    timing=False,
    progress_log=False,
    pager=False,
    table=False,
    width=0,
    fields=[],
)


def register(sub):
    parser = sub.add_parser(
        "manual",
        help="Search bundled guides, generate completion or inspect local prerequisites",
    )
    parser.add_argument("query", nargs="*", help="words to find in a single line")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--doctor", action="store_true")
    group.add_argument("--guide", action="store_true")
    group.add_argument("--completion", choices=("bash", "powershell"))
    group.add_argument("--exits", action="store_true")
    parser.set_defaults(func=lambda args: manual(args, sub.choices))
    for key, value in EXAMPLES.items():
        if key in sub.choices:
            sub.choices[key].epilog = ("Example: sentinel " + key + " " + value).strip()


def manual(args, commands):
    if args.doctor:
        paths = {
            p.name: {"path": str(p), "found": p.is_file()}
            for p in (
                OPENAPI_SPEC,
                WEB_INDEX,
                DEFAULT_SUITE,
                OPENAPI_SPEC.parent / "OFFLINE.md",
            )
        }
        report = dict(
            python=sys.version.split()[0],
            compatible=sys.version_info >= (3, 11),
            sqlite=sqlite3.sqlite_version,
            resources=paths,
            terminal=shutil.get_terminal_size().columns,
        )
        print(json.dumps(report, indent=2))
        return (
            0
            if report["compatible"] and all(info["found"] for info in paths.values())
            else 1
        )
    if args.guide:
        keys = sorted(EXAMPLES)
        for i, name in enumerate(keys, 1):
            print(f"{i:2}  {name}")
        selection = input("Select a command number to preview: ").strip()
        if not selection.isdigit() or not 1 <= int(selection) <= len(keys):
            return 2
        key = keys[int(selection) - 1]
        options = commands[key]._option_string_actions
        styles = [("standard", "")]
        for option in ("--table", "--quiet", "--timing", "--plain", "--json"):
            if option in options and option not in EXAMPLES[key].split():
                styles.append((option[2:], " " + option))
        if len(styles) > 1:
            for i, (name, _) in enumerate(styles, 1):
                print(f"{i:2}  {name}")
            choice = input("Choose an output style [1]: ").strip() or "1"
            if not choice.isdigit() or not 1 <= int(choice) <= len(styles):
                return 2
        else:
            choice = "1"
        print(
            ("sentinel " + key + " " + EXAMPLES[key]).rstrip()
            + styles[int(choice) - 1][1]
        )
        return 0
    if args.exits:
        print(
            json.dumps(
                {
                    "0": "completed",
                    "1": "gate, assertion, drift or integrity finding",
                    "2": "invalid input, incomplete review or output error",
                    "130": "interrupted",
                    "proxy": "child exit status can also propagate",
                },
                indent=2,
            )
        )
        return 0
    if args.completion:
        names = sorted(commands)
        flags = sorted(
            {
                flag
                for command in commands.values()
                for flag in command._option_string_actions
            }
        )
        words = " ".join(names + flags)
        if args.completion == "bash":
            print("complete -W '" + words + "' sentinel")
        else:
            print(
                "Register-ArgumentCompleter -Native -CommandName sentinel -ScriptBlock { param($wordToComplete) '"
                + words
                + "' -split ' ' | Where-Object { $_.StartsWith($wordToComplete) } }"
            )
        return 0
    for doc in sorted(OPENAPI_SPEC.parent.glob("*.md")):
        for number, line in enumerate(
            doc.read_text(encoding="utf-8-sig").splitlines(), 1
        ):
            if all(word.casefold() in line.casefold() for word in args.query) and (
                args.query or line.startswith("## ")
            ):
                print(f"{doc.name}:{number}  " + line)
    return 0


def options(parser):
    group = parser.add_argument_group("Local report options")
    group.add_argument("--profile-file", type=Path)
    group.add_argument("--profile-name")
    group.add_argument(
        "--origins",
        action="store_true",
        help="print display settings and sources without running",
    )
    group.add_argument(
        "--reproduce",
        action="store_true",
        help="print a sanitized command template without running",
    )
    group.add_argument("--fields", nargs="+", help="top-level result fields")
    group.add_argument("--width", type=int)
    for flag in ("plain", "quiet", "timing", "progress-log", "pager", "table"):
        group.add_argument(
            "--" + flag, action=argparse.BooleanOptionalAction, default=None
        )


def resolve(args):
    profile = {}
    if args.profile_file or args.profile_name:
        if not args.profile_file or not args.profile_name:
            raise ValueError("supply file and profile name")
        profile = json.loads(args.profile_file.read_text(encoding="utf-8-sig"))[
            args.profile_name
        ]
        if profile.keys() - DEFAULTS.keys():
            raise ValueError("unsupported profile settings")
    origins = {}
    for key, default in DEFAULTS.items():
        explicit = getattr(args, key)
        origin = (
            "argument"
            if explicit is not None
            else "profile"
            if key in profile
            else "default"
        )
        value = profile.get(key, default) if explicit is None else explicit
        if type(value) is not type(default):
            raise ValueError("invalid display profile")
        setattr(args, key, value)
        origins[key] = dict(value=value, source=origin)
    if (
        args.width < 0
        or not all(isinstance(k, str) for k in args.fields)
        or (args.pager and not sys.stdin.isatty())
    ):
        raise ValueError("invalid display settings")
    return origins


def reproduction(args):
    words = ["sentinel", args.action]
    for action in args.report_parser._actions:
        key = action.dest
        if key in DEFAULTS or key in (
            "help",
            "reproduce",
            "origins",
            "profile_file",
            "profile_name",
        ):
            continue
        value = getattr(args, key, None)
        if value is None or value == action.default or value == []:
            continue
        option = action.option_strings[:1]
        values = value if isinstance(action, argparse._AppendAction) else [value]
        for item in values:
            words.extend(option)
            if action.nargs == 0:
                continue
            for part in item if isinstance(item, list) else [item]:
                if type(part) in (float, int) or (
                    action.choices and part in action.choices
                ):
                    words.append(str(part))
                else:
                    words.append("REPLACE_" + key.upper())
    for k in DEFAULTS:
        if getattr(args, k) is True:
            words.append("--" + k.replace("_", "-"))
    if args.fields:
        words.append("--fields REPLACE_COLUMNS")
    if args.width:
        words.extend(["--width", str(args.width)])
    return " ".join(words)


def table(obj, width):
    size = max(15, width or shutil.get_terminal_size().columns)
    left = min(24, size // 3)
    lines = []
    for field, value in obj.items():
        a = textwrap.wrap(str(field), left) or [""]
        b = textwrap.wrap(json.dumps(value, ensure_ascii=True), size - left - 3) or [""]
        for i in range(max(len(a), len(b))):
            lines.append(
                (a[i] if i < len(a) else "").ljust(left)
                + " | "
                + (b[i] if i < len(b) else "")
            )
    return "\n".join(lines)


def output(args, result, code, start):
    computed = time.perf_counter_ns()
    view = {key: result[key] for key in args.fields} if args.fields else result
    text = (
        table(view, args.width)
        if args.table
        else json.dumps(view, indent=2, allow_nan=False)
    )
    formatted = time.perf_counter_ns()
    if args.out:
        with args.out.open("x", encoding="utf8") as stream:
            stream.write(text + "\n")
    elif not (args.quiet and code == 0):
        if args.pager:
            lines = text.splitlines()
            height = max(1, shutil.get_terminal_size().lines - 3)
            for i in range(0, len(lines), height):
                print("\n".join(lines[i : i + height]))
                if (
                    i + height < len(lines)
                    and input("Enter for more, q to quit: ").lower() == "q"
                ):
                    break
        else:
            print(text)
    if args.timing:
        print(
            json.dumps(
                dict(
                    evaluate_ns=computed - start,
                    format_ns=formatted - computed,
                    output_ns=time.perf_counter_ns() - formatted,
                )
            ),
            file=sys.stderr,
        )
    if args.progress_log:
        print(f"{args.action} finished with exit {code}", file=sys.stderr)
    return code


def suggest(parser, argv):
    if argv and not argv[0].startswith("-"):
        commands = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        ).choices
        if argv[0] not in commands:
            guess = difflib.get_close_matches(argv[0], list(commands), n=1)
            if guess:
                print(f"Did you mean sentinel {guess[0]}?", file=sys.stderr)
