"""Offline OpenAPI review and static client reference generation."""

import ast
from collections import defaultdict
import hashlib
from html import escape
import json
from pathlib import Path
import re
from urllib.parse import urlencode

from . import server
from .inventory import pointer

HTTP = {"get", "post", "delete", "put", "patch", "head", "options", "trace"}


def routes():
    tree = ast.parse(Path(server.__file__).read_text(encoding="utf8"))
    result = set()
    for handler in ast.walk(tree):
        if not isinstance(handler, ast.FunctionDef) or not handler.name.startswith(
            "do_"
        ):
            continue
        method = handler.name[3:]
        if method.lower() not in HTTP:
            continue
        for node in ast.walk(handler):
            if (
                isinstance(node, ast.Compare)
                and isinstance(node.left, ast.Name)
                and node.left.id == "path"
            ):
                for part in ast.walk(node.comparators[0]):
                    if (
                        isinstance(part, ast.Constant)
                        and isinstance(part.value, str)
                        and part.value.startswith("/")
                    ):
                        result.add(method + " " + part.value)
    return result - {"GET /", "GET /index.html", "GET /favicon.ico"}


def flatten(obj, path=""):
    yield path, obj
    if isinstance(obj, (list, dict)):
        for k, v in obj.items() if isinstance(obj, dict) else enumerate(obj):
            yield from flatten(v, path + "/" + pointer(str(k)))


def operations(spec):
    for path, methods in spec["paths"].items():
        for method, op in methods.items():
            if method in HTTP:
                yield method.upper() + " " + path, op


def preview(key, op):
    args = {}
    for p in op.get("parameters", []):
        if p.get("in") == "query":
            value = p.get("example", p.get("schema", {}).get("default"))
            if value is not None:
                args[p["name"]] = value
    uri = key + ("?" + urlencode(args) if args else "")
    lines = [uri + " HTTP/1.1", "Host: 127.0.0.1:8420"]
    if any("operatorToken" in scheme for scheme in op.get("security", [])):
        lines.append("Authorization: Bearer <operator-token>")
    content = op.get("requestBody", {}).get("content", {}).get("application/json", {})
    body = ""
    if "example" in content:
        body = json.dumps(content["example"], indent=2)
        lines += [
            "Content-Type: application/json",
            f"Content-Length: {len(body.encode())}",
        ]
    return "\r\n".join([*lines, "", body])


def summarize(spec):
    ids, params = defaultdict(list), defaultdict(set)
    deprecated, missing = [], []
    sizes, types = {}, {}
    nodes = dict(flatten(spec))
    for path, obj in nodes.items():
        if isinstance(obj, dict) and "$ref" in obj and isinstance(obj["$ref"], str):
            ref = obj["$ref"]
            if ref.startswith("#") and ref[1:] not in nodes:
                missing.append(path)
        if isinstance(obj, dict) and "/schema" in path and "type" in obj:
            types[path] = obj["type"]
    for key, op in operations(spec):
        if "operationId" in op:
            ids[op["operationId"]].append(key)
        if op.get("deprecated"):
            deprecated.append(key)
        for param in op.get("parameters", []):
            if param.get("in") == "query":
                params[param["name"]].add(
                    json.dumps(param.get("schema"), sort_keys=True)
                )
        for status, response in op["responses"].items():
            for mime, body in response.get("content", {}).items():
                if "example" in body:
                    sample = body["example"]
                    raw = (
                        sample
                        if mime == "text/plain"
                        else json.dumps(sample, sort_keys=True)
                    )
                    sizes[f"{key} {status} {mime}"] = len(raw.encode())
    return dict(
        version=spec["info"]["version"],
        digest=hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest(),
        duplicates={k: v for k, v in ids.items() if len(v) > 1},
        deprecated=deprecated,
        conflicting_parameters=sorted(k for k, v in params.items() if len(v) > 1),
        unresolved=missing,
        sizes=sizes,
        types=types,
    )


def inspect(spec, previous=None, coverage=None):
    from sdks.python.mcp_sentinel_sdk import POST_ROUTES, ROUTES

    result = summarize(spec)
    expected = set(dict(operations(spec)))
    implemented = routes()
    result.update(
        undocumented=sorted(implemented - expected),
        unimplemented=sorted(expected - implemented),
        requests={key: preview(key, op) for key, op in operations(spec)},
    )
    if coverage is not None:
        result["untested"] = sorted(expected - set(coverage))
    ts = server.REPO_ROOT / "sdks/typescript/index.ts"
    if ts.exists():
        other = set(
            re.findall(r'"(/(?:api/[^"?]+|healthz))"', ts.read_text(encoding="utf8"))
        )
        python = set(ROUTES.values()) | set(POST_ROUTES.values())
        result["client_routes"] = dict(
            python_only=sorted(python - other),
            typescript_only=sorted(other - python),
            shared=sorted(python & other),
        )
    if previous:
        old = summarize(previous)
        result["changes"] = dict(
            removed_operations=sorted(set(dict(operations(previous))) - expected),
            removed_fields=sorted(old["types"].keys() - result["types"].keys()),
            changed_types={
                k: [old["types"][k], v]
                for k, v in result["types"].items()
                if k in old["types"] and old["types"][k] != v
            },
            byte_delta={
                k: v - old["sizes"][k]
                for k, v in result["sizes"].items()
                if k in old["sizes"]
            },
        )
    return result


def ts_type(schema):
    kind = schema.get("type")
    if isinstance(kind, list):
        return " | ".join(ts_type(dict(schema, type=k)) for k in kind)
    if kind == "object":
        parts = []
        for key, val in schema.get("properties", {}).items():
            optional = "" if key in schema.get("required", []) else "?"
            parts.append(json.dumps(key) + optional + ": " + ts_type(val))
        return "{ " + "; ".join(parts) + " }" if parts else "Record<string, unknown>"
    if kind == "array":
        return "Array<" + ts_type(schema.get("items", {})) + ">"
    return {
        "integer": "number",
        "number": "number",
        "string": "string",
        "boolean": "boolean",
        "null": "null",
    }.get(kind, "unknown")


def declarations(spec):
    lines = []
    names = set()
    for key, op in operations(spec):
        messages = [("Request", "", op.get("requestBody", {}))]
        messages.extend(
            ("Response", "_" + status, response)
            for status, response in op["responses"].items()
        )
        for prefix, suffix, message in messages:
            for i, body in enumerate(message.get("content", {}).values()):
                ident = re.sub(
                    "[^a-zA-Z0-9_]", "_", op.get("operationId", key) + suffix
                )
                name = f"{prefix}_{ident}_{i}"
                if name in names:
                    raise ValueError("generated name collision")
                names.add(name)
                lines.append(f"export type {name} = {ts_type(body.get('schema', {}))};")
    return "\n".join(lines) + "\n"


EVENT_PAGES = [
    {"events": [], "next_before": None},
    {"events": [{"seq": 2}], "next_before": 2},
    {"events": [{"seq": 1}]},
]


def explorer(spec):
    summary = summarize(spec)
    blocks = [
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">',
        "<title>Sentinel API reference</title><style>body{font:16px/1.6 system-ui;margin:3rem auto;max-width:880px;padding:1rem;background:#f6f8fb;color:#172e43}details{background:white;margin:.7rem 0;padding:1rem;border-left:4px solid #007869}summary{cursor:pointer;font-weight:bold}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#132b42;color:#dcf6ee;padding:1rem}code{color:#056057}</style>",
        "<main><h1>Sentinel API reference</h1><p>Offline request previews and response examples</p>",
        "<p>Version "
        + escape(str(summary["version"]))
        + " &middot; "
        + summary["digest"][:12]
        + "</p>",
    ]
    blocks.append(
        "<h2>Errors and readiness</h2><p>A 400 response from /api/events includes an error string. Check limit and before. A 503 response from /readyz indicates an unavailable service. Check ready, audit_chain_valid and events when present. A failed check can return an error string instead.</p>"
    )
    blocks.append(
        "<h2>Event pagination</h2><p>Empty, intermediate and final pages. Pass next_before as before on the next request. Stop when the cursor is absent or null.</p>"
    )
    blocks.append(
        "<pre>"
        + escape(json.dumps(EVENT_PAGES, indent=2))
        + "</pre><h2>Operations</h2>"
    )
    for key, op in operations(spec):
        blocks.append(
            "<details><summary><code>"
            + escape(key)
            + "</code> &middot; "
            + escape(op.get("summary", ""))
            + "</summary>"
        )
        if op.get("description"):
            blocks.append("<p>" + escape(op["description"]) + "</p>")
        blocks.append("<pre>" + escape(preview(key, op)) + "</pre>")
        for status, response in op["responses"].items():
            blocks.append(
                "<h3>" + escape(status + " " + response["description"]) + "</h3>"
            )
            for mime, content in response.get("content", {}).items():
                blocks.append("<code>" + escape(mime) + "</code>")
                if "example" in content:
                    blocks.append(
                        "<pre>"
                        + escape(json.dumps(content["example"], indent=2))
                        + "</pre>"
                    )
        blocks.append("</details>")
    return "\n".join(blocks) + "</main></html>"
