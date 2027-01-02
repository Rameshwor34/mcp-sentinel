"""Offline approval for one exact local server invocation."""

import hashlib
import json
from pathlib import Path
import sys

from .signed_policy import LIMIT, key_from_file, read_bytes, unique

CONTEXT = b"mcp-sentinel/launch/v1\0"


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")


def digest(path):
    if not path.is_file():
        raise ValueError("Expected a regular file")
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def snapshot(server, command, files):
    if not command or not server or not isinstance(files, list):
        raise ValueError("Missing launch settings")
    executable = Path(command[0])
    if not executable.is_absolute() or executable.suffix.lower() in {".bat", ".cmd"}:
        raise ValueError("Use an absolute executable path")
    return dict(
        server=server,
        cwd=str(Path.cwd()),
        executable=str(executable.resolve(strict=True)),
        sha256=digest(executable),
        argv_sha256=hashlib.sha256(canonical(command)).hexdigest(),
        files={name: digest(Path(name)) for name in files},
    )


def sign(args):
    command = args.upstream
    if command[:1] == ["--"]:
        command = command[1:]
    try:
        key = key_from_file(args.private_key, private=True)
        files = [str(path.absolute()) for path in args.file]
        payload = snapshot(args.server_id, command, files)
        record = dict(
            payload=payload, signature=key.sign(CONTEXT + canonical(payload)).hex()
        )
        raw = canonical(record)
        if len(raw) > LIMIT:
            raise ValueError("Record too large")
        with args.out.open("xb") as stream:
            stream.write(raw)
    except (ValueError, OSError, RuntimeError, TypeError):
        print(
            "Launch signing failed. Check signing extra, key, absolute executable and unused output path.",
            file=sys.stderr,
        )
        return 2
    return 0


class LaunchGuard:
    def __init__(self, record, public_key):
        self.record = record
        self.key = key_from_file(public_key)

    def check(self, server, command):
        from cryptography.exceptions import InvalidSignature

        try:
            record = json.loads(
                read_bytes(self.record).decode("ascii"), object_pairs_hook=unique
            )
            if not isinstance(record, dict) or set(record) != {"payload", "signature"}:
                return False
            payload = record["payload"]
            self.key.verify(
                bytes.fromhex(record["signature"]), CONTEXT + canonical(payload)
            )
            if not isinstance(payload, dict) or not isinstance(
                payload.get("files"), dict
            ):
                return False
            return payload == snapshot(server, command, list(payload["files"]))
        except (
            InvalidSignature,
            ValueError,
            OSError,
            TypeError,
            RuntimeError,
            OverflowError,
        ):
            return False


def approved(guard, server, command, processor):
    if guard is None or guard.check(server, command):
        return True
    from .models import Decision

    event = processor._log_decision(
        "gateway/process",
        "stdio",
        Decision.DENY,
        "launch_approval_failed",
        ["Signed launch approval did not match"],
        0.0,
    )
    print(f"Launch approval failed (event {event.event_id})", file=sys.stderr)
    return False
