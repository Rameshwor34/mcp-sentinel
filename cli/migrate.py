"""Command line for staged, reversible configuration migration."""

import json
from pathlib import Path
import subprocess
import sys

from sentinel_core.migration import launch_check, migrate, recover


def register(sub):
    p = sub.add_parser(
        "migrate", help="Preview, stage or apply journaled local config wrapping"
    )
    p.add_argument("files", type=Path, nargs="*")
    p.add_argument("--server", action="append", default=[])
    p.add_argument("--python", type=Path, default=Path(sys.executable))
    p.add_argument("--journal", type=Path, help="private backup directory")
    p.add_argument("--keep", type=int, default=5)
    p.add_argument("--restore", type=Path, help="trusted journal entry to reverse")
    p.add_argument("--out", type=Path, help="create new preview or receipt")
    modes = p.add_mutually_exclusive_group()
    modes.add_argument(
        "--stage", type=Path, help="export to new directory without editing originals"
    )
    modes.add_argument(
        "--apply", type=Path, help="apply reviewed preview after checking for changes"
    )
    modes.add_argument(
        "--recover", type=Path, help="inspect a pending journal against one config"
    )
    p.add_argument(
        "--finalize",
        action="store_true",
        help="archive a reconciled pending journal without editing the config",
    )
    modes.add_argument(
        "--echo", action="store_true", help="launch only a synthetic echo fixture"
    )
    p.set_defaults(func=run)


def run(args):
    try:
        if args.out and args.out.exists():
            raise ValueError("output already exists")
        if args.finalize and not args.recover:
            raise ValueError("--finalize requires --recover")
        if args.recover:
            if len(args.files) != 1 or args.restore or args.server:
                raise ValueError("select one config and pending journal")
            result = recover(args.files[0], args.recover, finalize=args.finalize)
        elif args.echo:
            result = launch_check()
        else:
            if not args.files:
                raise ValueError("specify one or more input files")
            previous = (
                json.loads(args.apply.read_text(encoding="utf8"))
                if args.apply
                else None
            )
            result = migrate(
                args.files,
                names=args.server,
                python=args.python,
                journal=args.journal,
                restore=args.restore,
                stage=args.stage,
                apply=bool(args.apply),
                previous=previous,
                keep=args.keep,
            )
        if args.out:
            with args.out.open("x", encoding="utf8") as stream:
                json.dump(result, stream, indent=2)
        else:
            print(json.dumps(result, indent=2))
        return 1 if result.get("status") == "conflict" else 0
    except (
        OSError,
        ValueError,
        KeyError,
        AttributeError,
        TypeError,
        RecursionError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(
            str(exc) if type(exc) is ValueError else type(exc).__name__, file=sys.stderr
        )
        return 2
