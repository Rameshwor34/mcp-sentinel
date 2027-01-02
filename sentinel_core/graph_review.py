"""Explore local SentinelGraph snapshots without any graph service."""

from collections import deque
import shlex
import xml.etree.ElementTree as ET


def fixture(text):
    nodes, edges = [], []
    for line_number, line in enumerate(text.splitlines(), 1):
        fields = shlex.split(line, comments=True)
        if not fields:
            continue
        if fields[0] == "node" and len(fields) in (3, 4):
            nodes.append(
                dict(
                    id=fields[1],
                    kind=fields[2],
                    label=fields[-1] if len(fields) == 4 else fields[1],
                )
            )
        elif fields[0] == "edge" and len(fields) == 4:
            edges.append(
                dict(
                    src=fields[1],
                    rel=fields[2],
                    dst=fields[3],
                    evidence=[f"fixture line {line_number}"],
                )
            )
        else:
            raise ValueError("invalid graph fixture")
    return dict(nodes=nodes, edges=edges)


def reach(start, links, limit=None):
    distances = {start: 0}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if limit is not None and distances[node] >= limit:
            continue
        for other in sorted(links[node]):
            if other not in distances:
                distances[other] = distances[node] + 1
                queue.append(other)
    return distances


def clusters(links, reverse):
    """Iterative Kosaraju traversal, including self loops."""
    seen, order = set(), []
    for root in links:
        stack = [(root, False)]
        while stack:
            node, done = stack.pop()
            if done:
                order.append(node)
            elif node not in seen:
                seen.add(node)
                stack.append((node, True))
                stack.extend((n, False) for n in links[node] if n not in seen)
    seen.clear()
    for root in reversed(order):
        if root in seen:
            continue
        group, stack = set(), [root]
        while stack:
            node = stack.pop()
            if node not in seen:
                group.add(node)
                seen.add(node)
                stack.extend(reverse[node])
        if len(group) > 1 or root in links[root]:
            yield sorted(group)


def explore(data, start=None, target=None, hops=1, relations=(), previous=None):
    nodes = {n["id"]: n for n in data["nodes"]}
    if len(nodes) != len(data["nodes"]) or hops < 0 or (target and not start):
        raise ValueError("invalid nodes or search")
    edges = [e for e in data["edges"] if not relations or e["rel"] in relations]
    forward = {n: set() for n in nodes}
    reverse = {n: set() for n in nodes}
    for edge in edges:
        a, b = edge["src"], edge["dst"]
        forward[a].add(b)
        reverse[b].add(a)
    verbs = {}
    for edge in edges:
        verbs.setdefault((edge["src"], edge["dst"]), set()).add(
            edge["rel"].replace("_", " ").lower()
        )
    neighbors = {n: forward[n] | reverse[n] for n in nodes}
    remaining = set(nodes)
    groups = []
    for node in sorted(nodes):
        if node in remaining:
            component = sorted(reach(node, neighbors))
            remaining.difference_update(component)
            groups.append(component)
    credentials = {}
    for n, entry in nodes.items():
        if entry["kind"] == "Credential":
            tools = sorted(i for i in neighbors[n] if nodes[i]["kind"] == "Tool")
            if len(tools) > 1:
                credentials[n] = tools
    result = dict(
        components=groups,
        cycles=sorted(clusters(forward, reverse)),
        isolated=sorted(n for n in nodes if not neighbors[n]),
        shared_credentials=credentials,
        hubs=sorted(
            ((n, len(v)) for n, v in neighbors.items()), key=lambda x: (-x[1], x[0])
        ),
        adjacency=[
            dict(
                source=e["src"],
                relation=e["rel"],
                destination=e["dst"],
                evidence=e.get("evidence", []),
            )
            for e in edges
        ],
    )
    if previous is not None:
        old = {n["id"]: n for n in previous["nodes"]}
        old_links = {
            (e["src"], e["rel"], e["dst"])
            for e in previous["edges"]
            if not relations or e["rel"] in relations
        }
        new_links = {(e["src"], e["rel"], e["dst"]) for e in edges}
        result.update(
            added=sorted(nodes.keys() - old.keys()),
            removed=sorted(old.keys() - nodes.keys()),
            changed=sorted(n for n in nodes.keys() & old.keys() if nodes[n] != old[n]),
            connected=sorted(new_links - old_links),
            disconnected=sorted(old_links - new_links),
        )
    if start:
        result["neighborhood"] = reach(start, neighbors, hops)
        result["upstream"] = sorted(set(reach(start, reverse)) - {start})
    if target:
        if target not in nodes:
            raise ValueError("unknown destination")
        queue = deque([[start]])
        paths, budget = [], 10000
        while queue and len(paths) < 5 and budget:
            path = queue.popleft()
            if path[-1] == target:
                words = [nodes[start].get("label", start)]
                for a, b in zip(path, path[1:]):
                    words.extend(
                        [" or ".join(sorted(verbs[a, b])), nodes[b].get("label", b)]
                    )
                paths.append(dict(nodes=path, explanation=" ".join(words) + "."))
                continue
            for node in sorted(forward[path[-1]]):
                if node not in path:
                    queue.append(path + [node])
                    budget -= 1
                    if not budget:
                        break
        result.update(routes=paths, search_truncated=bool(queue))
    return result


def graphml(data, path, relations=()):
    root = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
    for key, kind in (
        ("name", "node"),
        ("kind", "node"),
        ("label", "node"),
        ("rel", "edge"),
    ):
        ET.SubElement(
            root,
            "key",
            {"id": key, "for": kind, "attr.name": key, "attr.type": "string"},
        )
    graph = ET.SubElement(root, "graph", edgedefault="directed")
    ids = {}
    for i, node in enumerate(data["nodes"]):
        ids[node["id"]] = f"n{i}"
        item = ET.SubElement(graph, "node", id=f"n{i}")
        for key in ("name", "kind", "label"):
            ET.SubElement(item, "data", key=key).text = (
                node["id"] if key == "name" else node.get(key, node["id"])
            )
    for edge in data["edges"]:
        if not relations or edge["rel"] in relations:
            item = ET.SubElement(
                graph, "edge", source=ids[edge["src"]], target=ids[edge["dst"]]
            )
            ET.SubElement(item, "data", key="rel").text = edge["rel"]
    encoded = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    ET.fromstring(encoded)
    with path.open("xb") as stream:
        stream.write(encoded)


def timeline(snapshots, relations=()):
    from html import escape
    import json

    frames = []
    previous = None
    for i, graph in enumerate(snapshots, 1):
        data = explore(graph, relations=relations, previous=previous)
        previous = graph
        badges = {}
        for field in ("added", "removed", "changed"):
            for key in data.get(field, []):
                badges.setdefault(key, set()).add(field)
        for a, _, b in data.get("connected", []):
            for key in (a, b):
                badges.setdefault(key, set()).add("new connection")
        nodes = {n["id"] for n in graph["nodes"]} | set(badges)
        items = []
        for key in sorted(nodes):
            tags = "".join(
                "<strong>" + v + "</strong>" for v in sorted(badges.get(key, ()))
            )
            items.append("<li>" + escape(key) + tags + "</li>")
        rows = []
        for edge in data["adjacency"]:
            values = [
                edge["source"],
                edge["relation"],
                edge["destination"],
                json.dumps(edge["evidence"], ensure_ascii=False),
            ]
            rows.append(
                "<tr>" + "".join("<td>" + escape(v) + "</td>" for v in values) + "</tr>"
            )
        frames.append(
            f"<section {'' if i == len(snapshots) else 'hidden'}><h2>Snapshot {i}</h2><ul>{''.join(items)}</ul>"
            "<table><thead><tr><th>Source</th><th>Relation</th><th>Destination</th><th>Evidence</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></section>"
        )
    return (
        """<!doctype html><html lang="en"><meta charset="utf-8"><title>Graph timeline</title>
    <style>body{font:16px/1.5 system-ui;color:#133140;max-width:60rem;margin:2rem auto;padding:1rem}
    strong{background:#c0f6e8;padding:.2rem .6rem;border-radius:7px;margin-left:.7rem;font-size:.85rem}
    input,table{width:100%}li{margin:.65rem 0}td,th{padding:.6rem;border-bottom:1px solid #cad9dc;text-align:left;overflow-wrap:anywhere}</style>
    <h1>Graph timeline</h1><label>Snapshot<input type="range" min="1" """
        + f'max="{len(frames)}" value="{len(frames)}"></label>'
        + '<main aria-live="polite">'
        + "".join(frames)
        + """</main><script>
    const slider=document.querySelector("input");
    slider.oninput=()=>document.querySelectorAll("section").forEach((s,i)=>s.hidden=i+1!==Number(slider.value))
    </script></html>"""
    )
