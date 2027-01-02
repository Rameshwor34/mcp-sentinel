"""Review local tools/list snapshots and input schemas without invoking tools."""
from collections import Counter
import difflib

from .inventory import pointer
from .schema_validator import _matches_type

SUPPORTED = set("type properties required enum minimum maximum minLength maxLength pattern additionalProperties".split())
ANNOTATIONS = set("title description examples default $schema $id $comment deprecated readOnly writeOnly".split())


def index(snapshot):
    tools = snapshot.get("result", snapshot).get("tools")
    if not isinstance(tools, list):
        raise ValueError("expected tools array")
    result = {}
    for tool in tools:
        name = tool["name"]
        if not isinstance(name, str) or name in result:
            raise ValueError("duplicate or invalid tool name")
        result[name] = tool
    return result


def walk(schema, path="", depth=0):
    if not isinstance(schema, dict):
        return
    yield path, schema, depth
    for key in ("properties", "$defs", "definitions", "patternProperties", "dependentSchemas"):
        for name, child in schema.get(key, {}).items():
            yield from walk(child, f"{path}/{key}/{pointer(name)}", depth+1)
    for key in ("items", "not", "if", "then", "else", "additionalProperties", "contains"):
        if key in schema:
            yield from walk(schema[key], f"{path}/{key}", depth+1)
    for key in ("oneOf", "anyOf", "allOf", "prefixItems"):
        for i, child in enumerate(schema.get(key, [])):
            yield from walk(child, f"{path}/{key}/{i}", depth+1)


def review(snapshot, search=""):
    rows, warnings, refs = [], [], []
    formats = Counter()
    depth = 0
    for name, tool in index(snapshot).items():
        nodes = {p:(s,d) for p,s,d in walk(tool.get("inputSchema", {}))}
        for path, (schema, level) in nodes.items():
            depth = max(depth, level)
            kind = schema.get("type", "unspecified")
            loc = dict(tool=name, pointer=path)
            if search.casefold() in (name + path).casefold():
                rows.append(dict(**loc, type=kind, depth=level))
            if "format" in schema:
                formats[schema["format"]] += 1
            if "$ref" in schema:
                target = schema["$ref"]
                refs.append(dict(**loc, target=target, local=target.startswith("#"),
                                 found=target.startswith("#") and target[1:] in nodes))
            for keyword in sorted(schema.keys() - SUPPORTED - ANNOTATIONS):
                warnings.append(dict(**loc, unsupported=keyword))
            for low, high in (("minimum","maximum"), ("minLength","maxLength"),
                              ("minItems","maxItems"), ("minProperties","maxProperties")):
                if low in schema and high in schema and schema[low] > schema[high]:
                    warnings.append(dict(**loc, contradiction=[low, high]))
            for key in schema.get("required", []):
                if key not in schema.get("properties", {}):
                    warnings.append(dict(**loc, undeclared=key,
                                         suggestions=difflib.get_close_matches(key, schema.get("properties", {}))))
            types = kind if isinstance(kind, list) else [kind]
            for group in ("enum", "default", "examples"):
                if group not in schema:
                    continue
                values = [schema[group]] if group == "default" else schema[group]
                for i, value in enumerate(values):
                    invalid = not any(_matches_type(value, t) for t in types)
                    if type(value) in (int,float):
                        invalid |= not schema.get("minimum",value) <= value <= schema.get("maximum",value)
                    if isinstance(value,str):
                        invalid |= not schema.get("minLength",0) <= len(value) <= schema.get("maxLength",len(value))
                    if group != "enum" and "enum" in schema:
                        invalid |= value not in schema["enum"]
                    if invalid:
                        warnings.append(dict(**loc, invalid=group, index=i))
    return dict(fields=rows, warnings=warnings, references=refs, formats=formats, max_depth=depth)


def delta(before, after):
    old, new = index(before), index(after)
    removed, added = sorted(old.keys()-new.keys()), sorted(new.keys()-old.keys())
    changes = {}
    for name in sorted(old.keys() & new.keys()):
        a, b = old[name], new[name]
        if a == b:
            continue
        summary = {"changed_keys": sorted(k for k in a.keys() | b.keys()
                                          if k not in a or k not in b or a[k] != b[k])}
        if "description" in summary["changed_keys"]:
            summary["words"] = [w for w in difflib.ndiff(a.get("description","").split(),
                                                         b.get("description","").split())
                                if w.startswith(("+ ", "- "))]
        left, right = ({p:s for p,s,_ in walk(t.get("inputSchema", {}))} for t in (a,b))
        fields = []
        for p in sorted(left.keys() | right.keys()):
            if p not in left or p not in right:
                fields.append(dict(pointer=p, status="introduced" if p in right else "removed"))
                continue
            x, y = left[p], right[p]
            for k in ("required","enum"):
                for sign, src, dst in (("added", y,x), ("removed", x,y)):
                    items = [v for v in src.get(k,[]) if v not in dst.get(k,[])]
                    if items:
                        fields.append(dict(pointer=p, keyword=k, change=sign, values=items))
            for k in ("default","type","minimum","maximum","minLength","maxLength","additionalProperties"):
                if (k in x,x.get(k)) != (k in y,y.get(k)):
                    fields.append(dict(pointer=p, keyword=k, before=x.get(k), after=y.get(k),
                                       was_present=k in x, present=k in y))
        changes[name] = dict(**summary, fields=fields)
    renames = [[a,b] for a in removed for b in added
               if old[a].get("inputSchema") and old[a]["inputSchema"] == new[b].get("inputSchema")]
    return dict(added=added, removed=removed, changed=changes, possible_renames=renames)


def history(snapshots):
    if len(snapshots) < 2:
        raise ValueError("supply at least two snapshots in chronological order")
    changes = [delta(a,b) for a,b in zip(snapshots, snapshots[1:])]
    churn = Counter(name for diff in changes for group in ("added","removed","changed") for name in diff[group])
    return dict(revisions=changes, churn=sorted(churn.items(), key=lambda pair: (-pair[1], pair[0])))
