"""Review structural config findings using stable location keys and private sidecars."""

from collections import defaultdict
from datetime import date
import difflib
import hashlib
import json
from pathlib import Path
import unicodedata

from .dlp import SECRET_PATTERNS
from .inventory import pointer, duplicates
from .models import ServerConfig, Severity
from .scanner import scan_server_config


def glossary():
    rules = {
        "CONFIG_SHELL_EXEC": (
            "command",
            "A direct shell launcher can interpret commands.",
            "bash",
        ),
        "CONFIG_INSECURE_HTTP": (
            "url",
            "A remote URL uses cleartext HTTP.",
            "http://example.invalid",
        ),
        "CONFIG_UNPINNED_NPX": (
            "args",
            "Automatic installation has no exact package version.",
            "npx -y demo",
        ),
    }
    demo = "TEST" * 5
    examples = {
        "AWS_ACCESS_KEY": "AKIA" + demo[:16],
        "ANTHROPIC_KEY": "sk-ant-" + demo,
        "OPENAI_KEY": "sk-" + demo,
        "GITHUB_TOKEN": "ghp_" + demo,
        "SLACK_TOKEN": "xoxb-" + demo,
        "SSN": "000-00-0000",
        "BEARER_TOKEN": "Bearer " + demo,
        "PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----\\nFICTIONAL\\n-----END PRIVATE KEY-----",
    }
    for label, _ in SECRET_PATTERNS:
        if label != "EMAIL":
            rules["CONFIG_SECRET_" + label] = (
                "env",
                f"A literal resembles {label} credential or private data.",
                json.dumps({"command": "demo", "env": {"DEMO": examples[label]}}),
            )
    return {
        rule: dict(field=field, reason=reason, example=example)
        for rule, (field, reason, example) in rules.items()
    }


def name_diff(a, b):
    return [
        {"left": a[i:j], "right": b[k:l], "index": [i, k]}
        for action, i, j, k, l in difflib.SequenceMatcher(
            None, a, b, autojunk=False
        ).get_opcodes()
        if action != "equal"
    ]


def evaluate(path, section, name, obj, rules, only_rule=None):
    if (
        not isinstance(obj, dict)
        or not isinstance(obj.get("args", []), list)
        or not isinstance(obj.get("env", {}), dict)
    ):
        raise ValueError("invalid entry")
    if not all(
        isinstance(v, str)
        for v in [
            obj.get("command", ""),
            obj.get("url", ""),
            *obj.get("args", []),
            *obj.get("env", {}).values(),
        ]
    ):
        raise ValueError("invalid launch values")
    if not (obj.get("command") or obj.get("url")):
        raise ValueError("no launcher")
    cfg = ServerConfig(
        name,
        "review",
        str(path),
        "http" if obj.get("url") else "stdio",
        obj.get("command"),
        obj.get("args", []),
        obj.get("url"),
        obj.get("env", {}),
    )
    result = []
    for item in scan_server_config(cfg, only_rule):
        rule = item.rule_id
        field = rules[rule]["field"]
        location = "/" + section + "/" + pointer(name) + "/" + field
        window = {field: "[masked]"}
        if field == "env":
            key = item.asset.removeprefix(f"{path}::{name}.env.")
            location += "/" + pointer(key)
            window = {"env": {key: "[masked]"}}
        if field == "args":
            window = {
                "args": [
                    "-y" if value == "-y" else "[masked]" for value in cfg.args[:8]
                ]
            }
        ident = hashlib.sha256(
            json.dumps([str(path), location, rule]).encode()
        ).hexdigest()[:24]
        result.append(
            dict(
                id=ident,
                path=str(path),
                server=name,
                pointer=location,
                rule=rule,
                severity=item.severity.value,
                reason=rules[rule]["reason"],
                evidence=window,
                remediation=item.remediation,
                confidence=item.confidence,
            )
        )
    return result


def review(paths, settings=None, baseline=None, server=None, rule=None, today=None):
    settings = settings or {}
    today = today or date.today()
    rules = glossary()
    if rule and rule not in rules:
        raise ValueError("unknown config rule")
    exceptions = settings.get("exceptions", {})
    for entry in exceptions.values():
        if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
            raise ValueError("missing justification")
        date.fromisoformat(entry["expires"])
    owners = sorted(
        ((Path(k).resolve(), v) for k, v in settings.get("owners", {}).items()),
        key=lambda pair: len(pair[0].parts),
        reverse=True,
    )
    findings, errors, permissions, comparisons = [], [], [], []
    groups = defaultdict(list)
    scope = {
        "files": sorted({str(p.resolve()) for p in paths}),
        "server": server,
        "rule": rule,
    }
    if baseline is not None and baseline["scope"] != scope:
        raise ValueError("incompatible baseline")
    compared = 0
    truncated = False
    for filename in scope["files"]:
        path = Path(filename)
        try:
            text = path.read_text(encoding="utf-8-sig")
            data = json.loads(text)
            if (
                not isinstance(data, dict)
                or next(duplicates(text), None)
                or not {"mcpServers", "servers"} & data.keys()
            ):
                raise ValueError("invalid map")
        except (ValueError, OSError, RecursionError) as exc:
            errors.append(dict(path=filename, error=type(exc).__name__))
            continue
        names = set()
        owner = next((v for folder, v in owners if path.is_relative_to(folder)), None)
        for section in ("servers", "mcpServers"):
            entries = data.get(section, {})
            if not isinstance(entries, dict):
                errors.append(dict(path=filename, section=section, error="invalid map"))
                continue
            for name, entry in entries.items():
                if server and server != name:
                    continue
                try:
                    matches = evaluate(path, section, name, entry, rules, rule)
                except (ValueError, TypeError, OSError):
                    errors.append(
                        dict(
                            path=filename,
                            section=section,
                            server=name,
                            error="invalid entry",
                        )
                    )
                    continue
                names.add(name)
                access = entry.get("permissions", [])
                if isinstance(access, dict):
                    access = [k for k, v in access.items() if v is True]
                permissions.append(
                    dict(
                        path=filename,
                        server=name,
                        section=section,
                        declared=[x for x in access if isinstance(x, str)]
                        if isinstance(access, list)
                        else [],
                        environment=sorted(entry.get("env", {})),
                        remote=bool(entry.get("url")),
                        invisible=[
                            dict(
                                index=i,
                                code=f"U+{ord(c):04X}",
                                name=unicodedata.name(c, "unnamed"),
                            )
                            for i, c in enumerate(name)
                            if unicodedata.category(c) in ("Cf", "Cc")
                        ],
                    )
                )
                for item in matches:
                    if rule and item["rule"] != rule:
                        continue
                    ident = item["id"]
                    ex = exceptions.get(ident)
                    active = bool(ex and date.fromisoformat(ex["expires"]) > today)
                    note = settings.get("notes", {}).get(ident)
                    item.update(
                        owner=owner,
                        note=note,
                        suppressed=active,
                        expired=bool(ex and not active),
                    )
                    groups[(filename, item["rule"])].append(ident)
                    findings.append(item)
        ordered = sorted(names, key=lambda x: (x.casefold(), x))
        for i, a in enumerate(ordered):
            if compared >= 20000:
                truncated |= i + 1 < len(ordered)
                break
            for j in range(i + 1, len(ordered)):
                b = ordered[j]
                if compared >= 20000:
                    truncated = True
                    break
                compared += 1
                if max(len(a), len(b)) > 256:
                    truncated = True
                    continue
                if (
                    a.casefold() == b.casefold()
                    or difflib.SequenceMatcher(None, a, b).ratio() >= 0.75
                ):
                    comparisons.append(
                        dict(
                            path=filename, left=a, right=b, differences=name_diff(a, b)
                        )
                    )
    regressions = []
    for ident, entry in exceptions.items():
        if "fixture" in entry:
            detector = entry["rule"]
            if detector not in rules:
                raise ValueError("unknown regression rule")
            if rule and detector != rule:
                continue
            matches = evaluate(
                "fixture", "servers", "demo", entry["fixture"], rules, detector
            )
            regressions.append(
                dict(id=ident, rule=detector, expected_match=False, passed=not matches)
            )
    severity = [s.value for s in Severity]
    findings.sort(
        key=lambda f: (
            f["suppressed"],
            bool(f["note"]),
            -severity.index(f["severity"]),
            f["id"],
        )
    )
    ids = {f["id"] for f in findings}
    active = {f["id"] for f in findings if not f["suppressed"]}
    prior = {
        f["id"] for f in (baseline or {}).get("findings", []) if not f["suppressed"]
    }
    missing = prior - active
    return dict(
        scope=scope,
        regressions=regressions,
        comparison_truncated=truncated,
        findings=findings,
        errors=errors,
        permissions=permissions,
        similar_names=comparisons,
        coverage=dict(reviewed=len(permissions), unreadable=len(errors)),
        clusters=[
            dict(path=p, rule=r, ids=items)
            for (p, r), items in groups.items()
            if len(items) > 1
        ],
        introduced=sorted(active - prior),
        resolved=[] if errors else sorted(missing),
        unverified=sorted(missing) if errors else [],
        unused=sorted(exceptions.keys() - ids),
        notebook=[
            dict(id=i, reason=e["reason"], still_matches=i in ids)
            for i, e in exceptions.items()
        ],
    )
