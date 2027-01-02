"""Local JSON policy design and scenario verification. No execution of tool calls."""

from collections import Counter, defaultdict
from datetime import timezone, timedelta
from fnmatch import fnmatchcase
from itertools import combinations, product
import hashlib
import json
import math
import operator
import time

from .archive_review import timestamp
from .inventory import duplicates
from .replay_study import DECISIONS

VARIABLES = {
    "subject": "caller ID",
    "tool": "server::tool",
    "tainted": "boolean input sensitivity",
    "args.*": "nested tool arguments",
    "hour": "local hour in the rule offset",
    "time": "ISO instant with offset",
}
OPS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
}


def template():
    return dict(
        groups={"operations": ["demo"], "staff": ["@operations"]},
        types={
            "args.amount": "number",
            "tainted": "boolean",
            "hour": "number",
            "subject": "string",
            "tool": "string",
        },
        snippets={"large": ["args.amount", "gt", 100]},
        rules=[
            dict(
                id="large-transfer",
                subject="@staff",
                tool="bank::transfer",
                effect="REQUIRE_HITL",
                rationale="Review amounts above the local cap",
                owner="demo",
                when=["large"],
            ),
            dict(
                id="routine",
                subject="@staff",
                tool="bank::*",
                effect="ALLOW",
                rationale="Permit routine work",
                owner="demo",
                when=[["tainted", "eq", False]],
            ),
        ],
        cases=[
            dict(
                id="small",
                subject="demo",
                tool="bank::transfer",
                args={"amount": 25},
                tainted=False,
                time="2026-01-01T19:00:00Z",
                expect="ALLOW",
            ),
            dict(
                id="large",
                subject="demo",
                tool="bank::transfer",
                args={"amount": 101},
                tainted=False,
                time="2026-01-01T19:00:00Z",
                expect="REQUIRE_HITL",
            ),
        ],
        tools=["bank::transfer", "bank::lookup"],
        bookmarks=["large"],
    )


def read(path):
    root = path.resolve().parent
    merged = dict(
        rules=[], groups={}, snippets={}, types={}, cases=[], tools=[], bookmarks=[]
    )
    files = {}
    origins = {}

    def visit(file, stack):
        file = file.resolve()
        if not file.is_relative_to(root):
            raise ValueError("include outside policy root")
        key = file.relative_to(root).as_posix()
        if key in stack:
            raise ValueError("include cycle: " + " -> ".join(stack + [key]))
        if key in files:
            return
        text = file.read_text(encoding="utf-8-sig")
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{key} line {exc.lineno}, column {exc.colno}\n"
                + (" " * (exc.colno - 1))
                + "^ "
                + exc.msg
            ) from None
        if next(duplicates(text), None):
            raise ValueError("duplicate key")
        files[key] = obj.get("include", [])
        for relative in files[key]:
            visit(file.parent / relative, stack + [key])
        for section in ("groups", "snippets", "types"):
            for name, value in obj.get(section, {}).items():
                if name in merged[section]:
                    raise ValueError("duplicate definition")
                merged[section][name] = value
        for i, rule in enumerate(obj.get("rules", [])):
            if rule["id"] in origins or not rule["id"]:
                raise ValueError("rule identifiers must be unique")
            origins[rule["id"]] = f"{key}#/rules/{i}"
            merged["rules"].append(rule)
        for section in ("cases", "tools", "bookmarks"):
            merged[section].extend(obj.get(section, []))

    visit(path, [])
    return merged, files, origins


def flatten(obj, prefix=""):
    result = {}
    for name, value in obj.items():
        path = prefix + name
        if isinstance(value, dict):
            result.update(flatten(value, path + "."))
        else:
            result[path] = value
    return result


def kind(value):
    return {int: "number", float: "number", str: "string", bool: "boolean"}.get(
        type(value), "other"
    )


def match(value, op, bound):
    if kind(value) != kind(bound) or op not in OPS:
        return False
    return OPS[op](value, bound)


def expand(groups):
    expanded = {}

    def members(name, path):
        if name in path:
            raise ValueError("group cycle")
        if name in expanded:
            return expanded[name]
        result = set()
        for member in groups[name]:
            if member.startswith("@"):
                result.update(members(member[1:], path + [name]))
            else:
                result.add(member)
        expanded[name] = sorted(result)
        return expanded[name]

    for name in groups:
        members(name, [])
    return expanded


def ruleset(data):
    groups = expand(data["groups"])
    used = set()
    tools = sorted(set(data["tools"]) | {c["tool"] for c in data["cases"]})
    fields = set(data["types"])
    for case in data["cases"]:
        fields.update(flatten(case))
    warnings = []
    calendar = defaultdict(list)
    outline = defaultdict(list)
    prepared = []
    for source in data["rules"]:
        rule = dict(source)
        key = rule["id"]
        if rule["effect"] not in DECISIONS:
            raise ValueError("unknown decision")
        if not rule.get("owner"):
            warnings.append(dict(id=key, reason="missing owner"))
        if rule.get("expires"):
            calendar[timestamp(rule["expires"]).date().isoformat()].append(key)
        subject = rule.get("subject", "*")
        outline[subject].append(
            dict(id=key, pattern=rule["tool"], rationale=rule.get("rationale", ""))
        )
        if subject.startswith("@"):
            used.add(subject[1:])
            rule["members"] = groups[subject[1:]]
        rule["targets"] = [t for t in tools if fnmatchcase(t, rule["tool"])]
        clauses = [
            data["snippets"][c] if isinstance(c, str) else c
            for c in rule.get("when", [])
        ]
        rule["when"] = clauses
        for field, op, bound in clauses:
            if (
                op not in OPS
                or kind(bound) == "other"
                or kind(bound) != data["types"].get(field, kind(bound))
            ):
                raise ValueError("invalid condition or literal type")
            if field not in fields:
                warnings.append(dict(id=key, reason="unknown variable", field=field))
            if kind(bound) == "number" and not math.isfinite(bound):
                raise ValueError("non-finite bound")
            for other, comparison, value in clauses:
                if field != other:
                    continue
                if (op == "eq" and not match(bound, comparison, value)) or (
                    op in ("gt", "gte")
                    and comparison in ("lt", "lte")
                    and (
                        bound > value
                        or (bound == value and (op == "gt" or comparison == "lt"))
                    )
                ):
                    warnings.append(
                        dict(id=key, reason="contradictory conditions", field=field)
                    )
        prepared.append(rule)
    overlap = []
    for left, right in combinations(prepared, 2):
        shared = sorted(set(left["targets"]) & set(right["targets"]))
        if shared:
            overlap.append(dict(first=left["id"], second=right["id"], tools=shared))
            if (
                not left["when"]
                and not left.get("expires")
                and left.get("subject", "*") in ("*", right.get("subject", "*"))
                and set(right["targets"]) <= set(left["targets"])
            ):
                warnings.append(
                    dict(id=right["id"], reason="shadowed in inventory", by=left["id"])
                )
    for people in data["groups"].values():
        used.update(p[1:] for p in people if p.startswith("@"))
    return prepared, dict(
        dictionary=VARIABLES,
        groups=groups,
        unused_groups=sorted(groups.keys() - used),
        outline=outline,
        warnings=warnings,
        expiry=calendar,
        overlap=overlap,
        fields=sorted(fields - {"id", "expect"}),
        wildcard_matches={r["id"]: r["targets"] for r in prepared},
    )


def evaluate(rules, ctx, at=None, compiled=False):
    trace = []
    instant = timestamp(at or ctx["time"]) if at or ctx.get("time") else None
    for rule in rules:
        start = time.perf_counter_ns()
        user = ctx["subject"]
        subject = rule.get("subject", "*")
        applicable = (
            user in rule["members"] if "members" in rule else subject in ("*", user)
        )
        applicable &= (
            ctx["tool"] in rule["targets"]
            if compiled
            else fnmatchcase(ctx["tool"], rule["tool"])
        )
        if (
            applicable
            and (rule.get("expires") or any(c[0] == "hour" for c in rule["when"]))
            and not instant
        ):
            raise ValueError("scheduled rules require a timestamp")
        expired = bool(
            instant and rule.get("expires") and instant >= timestamp(rule["expires"])
        )
        values = dict(ctx)
        if instant:
            values["hour"] = instant.astimezone(
                timezone(timedelta(minutes=rule.get("utc_offset_minutes", 0)))
            ).hour
        conditions = [
            dict(
                field=f,
                op=op,
                missing=f not in values,
                passed=f in values and match(values[f], op, v),
            )
            for f, op, v in rule["when"]
        ]
        matched = applicable and not expired and all(c["passed"] for c in conditions)
        trace.append(
            dict(
                id=rule["id"],
                matched=matched,
                expired=expired,
                effect=rule["effect"],
                conditions=conditions,
                ns=time.perf_counter_ns() - start,
            )
        )
    matches = [step for step in trace if step["matched"]]
    return dict(
        decision=matches[0]["effect"] if matches else "DENY",
        winner=matches[0]["id"] if matches else None,
        shadowed=[r["id"] for r in matches[1:]],
        missing=sorted(
            {c["field"] for step in trace for c in step["conditions"] if c["missing"]}
        ),
        trace=trace,
    )


def analyze(path, *, boolean=(), at=None, offsets=(), subject=None):
    data, files, origins = read(path)
    rules, lint = ruleset(data)
    if len(boolean) > 8 or any(data["types"].get(b) != "boolean" for b in boolean):
        raise ValueError("select up to eight boolean variables")
    outputs = []
    counts = Counter()
    failures = []
    ids = set()
    thresholds = []
    prior = None
    for case in data["cases"]:
        ctx = flatten(case)
        key = ctx.pop("id")
        if not isinstance(key, str) or not key or key in ids:
            raise ValueError("cases require unique nonempty identifiers")
        ids.add(key)
        expected = ctx.pop("expect", None)
        if expected is not None and expected not in DECISIONS:
            raise ValueError("unknown expected decision")
        result = evaluate(rules, ctx, at)
        compiled = evaluate(rules, ctx, at, compiled=True)
        if compiled["decision"] != result["decision"] or (
            expected is not None and result["decision"] != expected
        ):
            failures.append(key)
        counts[result["winner"]] += 1
        result.update(
            id=key,
            compiled_decision=compiled["decision"],
            parity=compiled["decision"] == result["decision"],
            origin=origins.get(result["winner"]),
            bookmark=key in data["bookmarks"],
            changed_fields=[]
            if prior is None
            else sorted(
                k
                for k in ctx.keys() | prior.keys()
                if k not in ctx or k not in prior or ctx[k] != prior[k]
            ),
        )
        prior = ctx
        if at or ctx.get("time"):
            instant = timestamp(at or ctx["time"])
            result["offsets"] = {
                str(o): instant.astimezone(timezone(timedelta(minutes=o))).isoformat()
                for o in offsets
            }
        if boolean:
            result["truth_table"] = []
            for values in product((False, True), repeat=len(boolean)):
                trial = dict(zip(boolean, values))
                result["truth_table"].append(
                    dict(
                        values=trial,
                        decision=evaluate(rules, ctx | trial, at)["decision"],
                    )
                )
        for rule in rules:
            for field, op, bound in rule["when"]:
                if kind(bound) == "number" and field != "hour":
                    for value in (bound - 1, bound, bound + 1):
                        thresholds.append(
                            dict(
                                case=key,
                                field=field,
                                value=value,
                                decision=evaluate(rules, ctx | {field: value}, at)[
                                    "decision"
                                ],
                            )
                        )
        outputs.append(result)
    scope = {}
    if subject:
        for tool in sorted(
            {t for rule in rules for t in rule["targets"]} | set(data["tools"])
        ):
            scope[tool] = evaluate(rules, dict(subject=subject, tool=tool), at)[
                "decision"
            ]
    return dict(
        lint,
        includes=files,
        origins=origins,
        cases=outputs,
        failures=failures,
        thresholds=thresholds,
        scope=scope,
        hits={r["id"]: counts[r["id"]] for r in rules},
        fallback=counts[None],
        snapshot=hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest(),
    )


def editor(path, at=None):
    """Portable draft editor. Keep all user text inside escaped textarea content."""
    from html import escape

    data, _, origins = read(path)
    _, info = ruleset(data)
    options = "".join(
        '<option value="' + escape(k, quote=True) + '"></option>'
        for k in info["fields"]
    )
    raw = path.read_text(encoding="utf-8-sig")
    draft = "sentinel-" + hashlib.sha256(str(path.resolve()).encode()).hexdigest()
    return (
        """<!doctype html><html lang="en"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width"><title>Sentinel policy draft</title>
    <style>body{background:#112434;color:#e9f7ff;font:16px system-ui;max-width:900px;margin:3rem auto;padding:1rem}
    textarea{display:block;box-sizing:border-box;width:100%;height:60vh;background:#071722;color:#cbe9ef;line-height:1.6;padding:1rem;margin:1rem 0}
    input,button{font:inherit;padding:.5rem;border-radius:5px;border:none}button{background:#99ebd7;color:#112434;margin:.4rem}</style>
    <h1>Policy draft</h1><p>Use synthetic inputs. Drafts stay in this browser where storage is available.
    Download the file and run sentinel design on it to check decisions.</p>
    """
        + scenarios(data, origins, at)
        + """<h2>Draft JSON</h2><label>Field <input id="field" list="known"></label><datalist id="known">"""
        + options
        + """</datalist>
    <button id="insert">Insert quoted field</button>
    <textarea aria-label="JSON policy" spellcheck="false" id="draft">"""
        + escape(raw)
        + """</textarea>
    <button id="format">Format JSON</button><button id="download">Download draft</button>
    <button id="reset">Restore original</button><p role="status" id="status"></p>
    <script>
    const by=id=>document.getElementById(id), box=by("draft"), original=box.value, key='"""
        + draft
        + """';
    function message(s){by("status").textContent=s}
    function save(){try{localStorage.setItem(key,box.value);message("Draft saved locally")}
      catch{message("Storage unavailable. Download to keep changes.")}}
    try{const old=localStorage.getItem(key);if(old!==null){box.value=old;message("Recovered local draft")}}catch{message("Storage unavailable")}
    box.oninput=save;
    by("insert").onclick=()=>{box.setRangeText(JSON.stringify(by("field").value));save();box.focus()};
    by("format").onclick=()=>{try{box.value=JSON.stringify(JSON.parse(box.value),null,2);save()}catch(e){message(e.message)}};
    by("reset").onclick=()=>{if(confirm("Discard draft?")){box.value=original;save()}};
    by("download").onclick=()=>{const a=document.createElement("a");a.download="policy-draft.json";
    a.href=URL.createObjectURL(new Blob([box.value],{type:"application/json"}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};
    </script></html>"""
    )


def scenarios(data, origins, at=None):
    """Materialize independent case variants using the same evaluator as the CLI."""
    from html import escape

    rules, _ = ruleset(data)
    variants = []
    for case in data["cases"]:
        ctx = flatten(case)
        ident = ctx.pop("id")
        ctx.pop("expect", None)

        def add(title, values):
            if len(variants) >= 2048:
                raise ValueError("too many editor scenarios")
            outcome = evaluate(rules, values, at)
            winner = outcome["winner"]
            variants.append(
                dict(
                    label=f"{ident} / {title}",
                    decision=outcome["decision"],
                    winner=winner,
                    origin=origins.get(winner),
                    index=next(
                        (i for i, r in enumerate(rules) if r["id"] == winner), None
                    ),
                    matches=[r["id"] for r in outcome["trace"] if r["matched"]],
                    missing=outcome["missing"],
                )
            )

        add("Original", ctx)
        options = {}
        for rule in rules:
            for field, _, value in rule["when"]:
                if field == "hour":
                    continue
                if kind(value) == "boolean":
                    options.setdefault(field, set()).update((False, True))
                elif kind(value) == "number":
                    options.setdefault(field, set()).update(
                        (value - 1, value, value + 1)
                    )
        for field, choices in options.items():
            for v in sorted(choices):
                add(field + " = " + json.dumps(v), ctx | {field: v})
    if not variants:
        return ""
    links = "".join(
        f'<details id="source-{i}"><summary>{escape(str(rule["id"]))} · {escape(origins[rule["id"]])}</summary><pre>{escape(json.dumps(rule, indent=2))}</pre></details>'
        for i, rule in enumerate(data["rules"])
    )
    return (
        """<section style="background:#1c384b;border-radius:12px;padding:1rem"><h2>Scenario explorer</h2>
    <p>These decisions use the original saved rules. Each choice changes one input.
    Regenerate the editor to evaluate a changed draft.</p>
    <label>Case and input <select id="scenario" style="max-width:100%;padding:.6rem"></select></label>
    <p role="status" id="verdict"></p><a style="color:#99ebd7" id="origin">Open winning rule</a>
    <p id="matches"></p><details id="sources"><summary>Source rules</summary>"""
        + links
        + """</details></section>
    <script>
    (()=>{
    const rows="""
        + json.dumps(variants).replace("<", "\\u003c")
        + """;
    const el=id=>document.getElementById(id),select=el("scenario"),link=el("origin");
    rows.forEach((r,i)=>select.add(new Option(r.label,i)));
    function show(){
      const r=rows[select.selectedIndex];
      el("verdict").textContent=r.decision+" · "+(r.winner||"Fallback");
      el("matches").textContent="Matching rules in order · "+(r.matches.join(", ")||"none")+" / Missing fields · "+(r.missing.join(", ")||"none");
      link.hidden=r.index===null;link.href="#source-"+r.index;
      link.textContent="Open "+r.origin;
      link.onclick=()=>{el("sources").open=true;el("source-"+r.index).open=true}
    }
    select.onchange=show;show();
    })()
    </script>"""
    )
