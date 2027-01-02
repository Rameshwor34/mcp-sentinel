"""Explore local SentinelGraph snapshots without any graph service."""
from collections import deque
import shlex
import xml.etree.ElementTree as ET


def fixture(text):
    nodes, edges = [], []
    for line in text.splitlines():
        fields = shlex.split(line, comments=True)
        if not fields:
            continue
        if fields[0] == "node" and len(fields) in (3,4):
            nodes.append(dict(id=fields[1], kind=fields[2], label=fields[-1] if len(fields)==4 else fields[1]))
        elif fields[0] == "edge" and len(fields) == 4:
            edges.append(dict(src=fields[1], rel=fields[2], dst=fields[3]))
        else:
            raise ValueError("invalid graph fixture")
    return dict(nodes=nodes, edges=edges)


def reach(start, links, limit=None):
    distances = {start:0}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if limit is not None and distances[node] >= limit:
            continue
        for other in sorted(links[node]):
            if other not in distances:
                distances[other] = distances[node]+1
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
                stack.append((node,True))
                stack.extend((n,False) for n in links[node] if n not in seen)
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
        if len(group)>1 or root in links[root]:
            yield sorted(group)


def explore(data, start=None, target=None, hops=1, relations=(), previous=None):
    nodes = {n["id"]:n for n in data["nodes"]}
    if len(nodes) != len(data["nodes"]) or hops < 0 or (target and not start):
        raise ValueError("invalid nodes or search")
    edges = [e for e in data["edges"] if not relations or e["rel"] in relations]
    forward = {n:set() for n in nodes}
    reverse = {n:set() for n in nodes}
    for edge in edges:
        a,b = edge["src"],edge["dst"]
        forward[a].add(b)
        reverse[b].add(a)
    neighbors = {n:forward[n] | reverse[n] for n in nodes}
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
            if len(tools)>1:
                credentials[n] = tools
    result = dict(components=groups, cycles=sorted(clusters(forward,reverse)),
                  isolated=sorted(n for n in nodes if not neighbors[n]),
                  shared_credentials=credentials,
                  hubs=sorted(((n,len(v)) for n,v in neighbors.items()),key=lambda x:(-x[1],x[0])),
                  adjacency=[dict(source=e["src"], relation=e["rel"], destination=e["dst"],
                                  evidence=e.get("evidence",[])) for e in edges])
    if previous is not None:
        old = {n["id"]:n for n in previous["nodes"]}
        old_links = {(e["src"],e["rel"],e["dst"]) for e in previous["edges"]
                     if not relations or e["rel"] in relations}
        new_links = {(e["src"],e["rel"],e["dst"]) for e in edges}
        result.update(added=sorted(nodes.keys()-old.keys()), removed=sorted(old.keys()-nodes.keys()),
                      changed=sorted(n for n in nodes.keys() & old.keys() if nodes[n]!=old[n]),
                      connected=sorted(new_links-old_links), disconnected=sorted(old_links-new_links))
    if start:
        result["neighborhood"] = reach(start,neighbors,hops)
        result["upstream"] = sorted(set(reach(start,reverse))-{start})
    if target:
        if target not in nodes:
            raise ValueError("unknown destination")
        queue = deque([[start]])
        paths, budget = [], 10000
        while queue and len(paths)<5 and budget:
            path = queue.popleft()
            if path[-1] == target:
                paths.append(dict(nodes=path, explanation=" then ".join(nodes[n].get("label",n) for n in path)))
                continue
            for node in sorted(forward[path[-1]]):
                if node not in path:
                    queue.append(path+[node])
                    budget -= 1
                    if not budget:
                        break
        result.update(routes=paths, search_truncated=bool(queue))
    return result


def graphml(data, path, relations=()):
    root = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
    for key, kind in (("name","node"),("kind","node"),("label","node"),("rel","edge")):
        ET.SubElement(root,"key",{"id":key,"for":kind,"attr.name":key,"attr.type":"string"})
    graph = ET.SubElement(root,"graph",edgedefault="directed")
    ids = {}
    for i,node in enumerate(data["nodes"]):
        ids[node["id"]] = f"n{i}"
        item = ET.SubElement(graph,"node",id=f"n{i}")
        for key in ("name","kind","label"):
            ET.SubElement(item,"data",key=key).text = node["id"] if key=="name" else node.get(key,node["id"])
    for edge in data["edges"]:
        if not relations or edge["rel"] in relations:
            item = ET.SubElement(graph,"edge",source=ids[edge["src"]],target=ids[edge["dst"]])
            ET.SubElement(item,"data",key="rel").text = edge["rel"]
    encoded = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    ET.fromstring(encoded)
    with path.open("xb") as stream:
        stream.write(encoded)
