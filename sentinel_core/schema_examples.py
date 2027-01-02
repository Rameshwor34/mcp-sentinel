"""Bounded examples, branch traces and reachability for local JSON Schema subsets."""

from html import escape
import json
import math
from .catalog_review import index, walk
from .inventory import pointer
from .schema_validator import _matches_type

SUPPORTED = {
    "type",
    "properties",
    "items",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "enum",
    "const",
    "additionalProperties",
    "default",
    "required",
    "oneOf",
    "anyOf",
    "allOf",
    "title",
    "description",
    "examples",
    "$defs",
    "definitions",
    "$ref",
    "$schema",
    "$comment",
    "minItems",
    "maxItems",
}


def same(a, b):
    if type(a) in (float, int) and type(b) in (float, int):
        return a == b
    return type(a) == type(b) and a == b


def validate(value, schema, nodes, location="", depth=0, budget=None):
    if budget is None:
        budget = [4096]
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("validation work limit")
    if depth > 30:
        return [dict(path=location, reason="depth limit")]
    errors = []

    def error(reason):
        errors.append(dict(path=location, reason=reason))

    if isinstance(schema, bool):
        if not schema:
            error("false schema")
        return errors
    if "$ref" in schema:
        ref = schema["$ref"]
        if ref.startswith("#") and ref[1:] in nodes:
            errors.extend(
                validate(value, nodes[ref[1:]], nodes, location, depth + 1, budget)
            )
        else:
            error("unresolved reference")
    kinds = schema.get("type")
    if kinds and not any(
        _matches_type(value, t) for t in (kinds if isinstance(kinds, list) else [kinds])
    ):
        error("type")
    if "enum" in schema and not any(same(value, item) for item in schema["enum"]):
        error("enum")
    if "const" in schema and not same(value, schema["const"]):
        error("const")
    if type(value) in (float, int) and not schema.get(
        "minimum", value
    ) <= value <= schema.get("maximum", value):
        error("numeric bounds")
    if isinstance(value, str) and not schema.get("minLength", 0) <= len(
        value
    ) <= schema.get("maxLength", len(value)):
        error("length")
    if isinstance(value, list):
        if (
            not schema.get("minItems", 0)
            <= len(value)
            <= schema.get("maxItems", len(value))
        ):
            error("item count")
        if "items" in schema:
            for i, item in enumerate(value):
                errors.extend(
                    validate(
                        item,
                        schema["items"],
                        nodes,
                        location + "/" + str(i),
                        depth + 1,
                        budget,
                    )
                )
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                error("missing " + key)
        for k, item in value.items():
            sub = props.get(k, schema.get("additionalProperties", True))
            errors.extend(
                validate(
                    item, sub, nodes, location + "/" + pointer(k), depth + 1, budget
                )
            )
    for key in ("allOf", "anyOf", "oneOf"):
        if key in schema:
            branches = [
                validate(value, b, nodes, location, depth + 1, budget)
                for b in schema[key]
            ]
            count = sum(not row for row in branches)
            if (
                count == 0
                or (key == "oneOf" and count != 1)
                or (key == "allOf" and count != len(branches))
            ):
                errors.append(
                    dict(path=location, reason=key, branches=branches, matches=count)
                )
    for keyword in schema.keys() - SUPPORTED:
        error("unsupported " + keyword)
    return errors


def sample(schema, nodes, depth=0, budget=None):
    if budget is None:
        budget = [512]
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("example work limit")
    if not isinstance(schema, dict) or depth > 12:
        return None
    if "$ref" in schema:
        return sample(nodes.get(schema["$ref"][1:]), nodes, depth + 1, budget)
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][0]
    for key in ("oneOf", "anyOf", "allOf"):
        if key in schema:
            for branch in schema[key]:
                candidate = sample(branch, nodes, depth + 1, budget)
                if not validate(candidate, schema, nodes):
                    return candidate
            return None
    kind = schema.get("type", "object" if "properties" in schema else "null")
    if isinstance(kind, list):
        kind = kind[0]
    if kind == "object":
        return {
            k: sample(schema.get("properties", {}).get(k, {}), nodes, depth + 1, budget)
            for k in schema.get("required", [])
        }
    if kind == "array":
        count = schema.get("minItems", 0)
        if count > 32 or (count > 1 and depth > 4):
            raise ValueError("example array too large")
        return [
            sample(schema.get("items", {}), nodes, depth + 1, budget)
            for _ in range(count)
        ]
    if kind == "string":
        minimum = schema.get("minLength", 0)
        if minimum > 4096:
            raise ValueError("example string too large")
        return "x" * minimum
    if kind in ("number", "integer"):
        value = min(schema.get("maximum", 0), 0)
        if kind == "integer":
            value = math.floor(value)
        value = max(value, schema.get("minimum", value))
        return math.ceil(value) if kind == "integer" else value
    return False if kind == "boolean" else None


def boundary(schema, key, nodes, remaining):
    limit = schema[key]
    if remaining[0] <= 0:
        return {"skipped": "boundary output limit"}
    try:
        if key.endswith("Length"):
            if not 0 <= limit <= 4096:
                raise ValueError("string limit")
            value = "x" * limit
        elif key.endswith("Items"):
            if not 0 <= limit <= 32:
                raise ValueError("array limit")
            value = sample(
                {"type": "array", "minItems": limit, "items": schema.get("items", {})},
                nodes,
            )
        else:
            value = limit
            if schema.get("type") == "integer":
                value = math.ceil(limit) if key == "minimum" else math.floor(limit)
        errors = validate(value, schema, nodes)
        if errors:
            return {"errors": errors}
        remaining[0] -= len(json.dumps(value))
        if remaining[0] < 0:
            raise ValueError("boundary output limit")
        return {"example": value}
    except ValueError as exc:
        return {"skipped": str(exc)}


def analyze(snapshot, corpus=()):
    tools = index(snapshot)
    samples = {}
    remaining = [262144]
    validations = []
    for name, tool in tools.items():
        root = tool.get("inputSchema", {})
        nodes = {p: s for p, s, _ in walk(root)}
        refs = {
            p: s["$ref"][1:]
            for p, s in nodes.items()
            if "$ref" in s and s["$ref"].startswith("#")
        }
        links = {p: [] for p in nodes}
        definitions = set()
        for path in nodes:
            if path:
                parent = path.rsplit("/", 1)[0]
                if parent.endswith(("/$defs", "/definitions")):
                    definitions.add(path)
                else:
                    while parent not in nodes and parent:
                        parent = parent.rsplit("/", 1)[0]
                    links[parent].append(path)
            if refs.get(path) in nodes:
                links[path].append(refs[path])
        visited = set()
        cycles = []

        def visit(p, trail):
            if p in trail:
                cycles.append(trail[trail.index(p) :] + [p])
            elif p not in visited:
                visited.add(p)
                for child in links[p]:
                    visit(child, trail + [p])

        visit("", [])
        bounds = []
        overlaps = []
        nullable = []
        for p, s in nodes.items():
            for k in (
                "minimum",
                "maximum",
                "minLength",
                "maxLength",
                "minItems",
                "maxItems",
            ):
                if k in s:
                    bounds.append(
                        dict(
                            field=p,
                            limit=k,
                            value=s[k],
                            **boundary(s, k, nodes, remaining),
                        )
                    )
            for key in ("oneOf", "anyOf"):
                if key in s:
                    for branch in s[key]:
                        trial = sample(branch, nodes)
                        hits = [
                            i
                            for i, b in enumerate(s[key])
                            if not validate(trial, b, nodes)
                        ]
                        if len(hits) > 1:
                            overlaps.append(
                                dict(field=p, keyword=key, example=trial, branches=hits)
                            )
                            break
            for k, sub in s.get("properties", {}).items():
                nullable.append(
                    dict(
                        field=p + "/properties/" + pointer(k),
                        omittable=k not in s.get("required", []),
                        accepts_null=not validate(None, sub, nodes),
                    )
                )
        demo = sample(root, nodes)
        errors = validate(demo, root, nodes)
        samples[name] = dict(
            example=demo if not errors else None,
            errors=errors,
            cycles=cycles,
            unused=sorted(definitions - visited),
            bounds=bounds,
            overlaps=overlaps,
            nullable=nullable,
        )
        for i, call in enumerate(corpus):
            if call["name"] == name:
                validations.append(
                    dict(
                        index=i,
                        tool=name,
                        errors=validate(call["arguments"], root, nodes),
                    )
                )
    for i, call in enumerate(corpus):
        if call["name"] not in tools:
            validations.append(
                dict(
                    index=i,
                    tool=call["name"],
                    errors=[dict(path="", reason="missing tool")],
                )
            )
    return dict(
        samples=samples, corpus=sorted(validations, key=lambda row: row["index"])
    )


def outline(snapshot):
    def tree(obj):
        if isinstance(obj, dict):
            return "".join(
                "<details><summary>" + escape(k) + "</summary>" + tree(v) + "</details>"
                for k, v in obj.items()
            )
        if isinstance(obj, list):
            return "".join("<div>" + tree(v) + "</div>" for v in obj)
        return "<code>" + escape(json.dumps(obj)) + "</code>"

    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>Tool input schemas</title>'
        "<style>body{max-width:780px;margin:3rem auto;font:16px/1.6 system-ui;color:#16344a}details,div{margin-left:1rem;border-left:1px solid #ccd;padding-left:1rem}summary{cursor:pointer}code{overflow-wrap:anywhere}</style>"
        "<h1>Tool input schemas</h1>"
        + tree({k: v.get("inputSchema", {}) for k, v in index(snapshot).items()})
        + "</html>"
    )
