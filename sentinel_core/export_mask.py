"""Optional local report sanitizer. Never print original inputs in real-file mode."""

from collections import Counter
import json
import re
from time import perf_counter_ns
from urllib.parse import urlsplit, urlunsplit

from .dlp import SECRET_PATTERNS
from .inventory import pointer

EXAMPLE = {
    "contact": "demo@example.invalid",
    "repeat": "demo@example.invalid",
    "url": "https://example.invalid/docs?token=synthetic",
    "file": "/home/demo/report.txt",
    "headers": {"Cookie": "fictional", "Content-Type": "application/json"},
    "message": '{"password":"fictional"}',
}
SENSITIVE = re.compile(
    r"api[_-]?key|secret|password|token|private[_-]?key|credential|authorization|cookie",
    re.I,
)
URL = re.compile(r"https?://[^\s<>\"']+", re.I)
HOME = re.compile(r"((?:[a-z]:)?[/\\](?:home|users)[/\\])([^/\\\s]+)", re.I)
MASK = re.compile(r"\[REDACTED:[A-Z0-9_]+(?:#\d+)?\]")
LEGEND = {k: k.lower().replace("_", " ") for k, _ in SECRET_PATTERNS}
LEGEND.update(
    KEY_NAME="sensitive property",
    FIELD="selected field",
    HEADER="unapproved header",
    USER="home directory user",
    URL="URL credentials, query or fragment",
    VALUE="fixed placeholder",
)


class Masker:
    def __init__(self, policy=None):
        policy = policy or {}
        self.fields = policy.get("fields", {})
        self.style = policy.get("style", "category")
        self.allowed = {
            h.casefold() for h in policy.get("headers", ["content-type", "accept"])
        }
        self.limit = policy.get("budget", 50)
        if (
            not isinstance(self.limit, int)
            or self.limit < 0
            or any(
                style not in ("category", "fixed", "alias")
                for style in [self.style, *self.fields.values()]
            )
        ):
            raise ValueError("invalid masking settings")
        self.aliases = {}
        self.counts, self.timing, self.overlaps = Counter(), Counter(), Counter()
        self.evidence = []
        self.channels = Counter()

    def replacement(self, kind, value, style=None):
        if isinstance(value, str) and MASK.fullmatch(value):
            return value
        style = style or self.style
        self.counts[kind] += 1
        if style == "fixed":
            token = "[REDACTED:VALUE]"
        elif style == "alias":
            key = (kind, json.dumps(value, sort_keys=True))
            number = self.aliases.setdefault(key, len(self.aliases) + 1)
            token = f"[REDACTED:{kind}#{number}]"
        else:
            token = f"[REDACTED:{kind}]"
        if len(self.evidence) < self.limit:
            self.evidence.append({"kind": kind, "replacement": token})
        return token

    def url(self, match):
        raw = match.group()
        try:
            parts = urlsplit(raw)
        except ValueError:
            return self.replacement("URL", raw)
        if "@" not in parts.netloc and not parts.query and not parts.fragment:
            return raw
        self.counts["URL"] += 1
        return urlunsplit(
            (parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", "")
        )

    def text(self, value):
        value = URL.sub(self.url, value)
        value = HOME.sub(lambda m: m[1] + self.replacement("USER", m[2]), value)
        spans = []
        for label, pattern in SECRET_PATTERNS:
            start = perf_counter_ns()
            spans.extend((m.start(), m.end(), label) for m in pattern.finditer(value))
            self.timing[label] += perf_counter_ns() - start
        # Union overlapping matches to avoid exposing the suffix of a longer detector.
        ranges = []
        for start, end, kind in sorted(spans, key=lambda s: (s[0], -s[1])):
            if ranges and start < ranges[-1][1]:
                a, b, winner = ranges[-1]
                self.overlaps[winner + " before " + kind] += 1
                ranges[-1] = (a, max(end, b), winner)
            else:
                ranges.append((start, end, kind))
        parts, pos = [], 0
        for start, end, kind in ranges:
            parts.extend((value[pos:start], self.replacement(kind, value[start:end])))
            pos = end
        parts.append(value[pos:])
        return "".join(parts)

    def visit(self, obj, path="", headers=False):
        if path in self.fields:
            return self.replacement("FIELD", obj, self.fields[path])
        if isinstance(obj, dict):
            result = {}
            for key, val in obj.items():
                child = path + "/" + pointer(key)
                name = self.text(key)
                if name in result:
                    raise ValueError("masked keys collide")
                if headers and key.casefold() not in self.allowed:
                    clean = self.replacement("HEADER", val)
                elif SENSITIVE.search(key):
                    clean = self.replacement("KEY_NAME", val, self.fields.get(child))
                else:
                    header = key.casefold() in (
                        "headers",
                        "requestheaders",
                        "responseheaders",
                    )
                    if header and not isinstance(val, dict):
                        clean = self.replacement("HEADER", val)
                    else:
                        clean = self.visit(val, child, header)
                result[name] = clean
            self.channels["headers" if headers else "objects"] += 1
            return result
        if isinstance(obj, list):
            return [self.visit(v, path + "/" + str(i)) for i, v in enumerate(obj)]
        if isinstance(obj, str):
            self.channels["strings"] += 1
            if obj.lstrip().startswith(("{", "[")):
                try:
                    parsed = json.loads(obj)
                except ValueError:
                    pass
                else:
                    if isinstance(parsed, (dict, list)):
                        self.channels["embedded_json"] += 1
                        return json.dumps(self.visit(parsed, path), ensure_ascii=False)
            return self.text(obj)
        return obj

    def report(self):
        return dict(
            counts=self.counts,
            legend={k: LEGEND[k] for k in self.counts},
            samples=self.evidence,
            overlaps=self.overlaps,
            detector_ns=self.timing,
            channels=self.channels,
            rule="Earliest match wins; longest at equal start. Mask the entire union.",
        )


def clean(value, policy=None):
    masker = Masker(policy)
    result = masker.visit(value)
    serialized = json.dumps(result, allow_nan=False)
    if json.loads(serialized) != result:
        raise ValueError("invalid output")
    checked = Masker(policy).visit(result)
    if checked != result:
        raise ValueError("masking preflight failed")
    return result, masker.report()


def chunks(parts, limit=4194304):
    """Buffer a bounded record until complete so split tokens are never emitted."""
    buffer = bytearray()
    for part in parts:
        if len(buffer) + len(part) > limit:
            raise ValueError("record too large")
        buffer.extend(part)
    return clean(json.loads(buffer))[0]


def review_channels(cases, policy=None):
    """Run synthetic expectations independently. Never echo fixture values."""
    results = []
    channels = {}
    for index, case in enumerate(cases):
        channel = case["channel"]
        expected = case["expected_mask"]
        if type(expected) is not bool or channel not in (
            "audit",
            "dashboard",
            "file",
            "console",
            "headers",
            "connector",
            "sdk",
        ):
            raise ValueError("invalid masking expectation")
        sample = case["sample"]
        if channel == "headers":
            sample = {"headers": sample}
        output, report = clean(sample, policy)
        changed = bool(report["counts"])
        outcome = "pass" if changed == expected else ("overmask" if changed else "miss")
        results.append(
            dict(
                index=index,
                channel=channel,
                outcome=outcome,
                detectors=sorted(report["counts"]),
            )
        )
        row = channels.setdefault(channel, Counter())
        row["checked"] += 1
        row["masked"] += int(changed)
        row[outcome] += 1
    if not results:
        raise ValueError("missing synthetic cases")
    return dict(
        cases=results,
        coverage=channels,
        passed=all(r["outcome"] == "pass" for r in results),
    )
