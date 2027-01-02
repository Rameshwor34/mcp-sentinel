"""Value-free, field-level lineage for local event fixtures and exported metadata."""
from collections import Counter,defaultdict


def example():
    return {"dictionary":{"private":"restricted contact information","internal":"staff information"},
            "events":[
                {"id":"one","server":"directory","field":"/email","labels":["private"],"ms":0},
                {"id":"two","server":"workspace","field":"/name","labels":["internal"],"ms":3},
                {"id":"three","server":"report","field":"/contact","parents":["one","two"],
                 "ms":8,"expect":["private","internal"],"note":"Combine name and address"},
                {"id":"four","server":"report","field":"/count","parents":["three"],"ms":10,
                 "release":{"private":"Only a count remains"},"expect":["internal"]}],
            "bookmarks":["three"]}


def inspect(data, *, focus=None, depth=50, label=None, previous=None):
    if depth<0:
        raise ValueError("negative depth")
    dictionary = data.get("dictionary",{})
    events = {}
    for event in data["events"]:
        key = event["id"]
        if not isinstance(key,str) or not key or key in events:
            raise ValueError("duplicate or empty event identifier")
        if type(event["ms"]) is not int or event["ms"] < 0:
            raise ValueError("invalid timestamp")
        if not all(isinstance(event.get(k),str) for k in ("server","field")):
            raise ValueError("missing server or field")
        for field in ("parents","labels","expect"):
            values = event.get(field,[])
            if not isinstance(values,list) or not all(isinstance(x,str) and x for x in values):
                raise ValueError("invalid event list")
        if any(not isinstance(reason,str) or not reason.strip() for reason in event.get("release",{}).values()):
            raise ValueError("release needs a reason")
        events[key] = event
    ordered = sorted(events,key=lambda k:events[k]["ms"])
    if focus is not None and focus not in events:
        raise ValueError("unknown focus")
    chosen = set(events) if focus is None else {focus}
    if focus:
        frontier = {focus}
        for _ in range(depth):
            frontier = {p for key in frontier for p in events[key].get("parents",[]) if p in events}-chosen
            if not frontier:
                break
            chosen.update(frontier)
    missing, truncated, cycles, links = [],[],[],[]
    children = defaultdict(set)
    labels = {}
    known = set()
    for key in ordered:
        if key not in chosen:
            continue
        event = events[key]
        labels[key] = {kind:{key} for kind in event.get("labels",[])}
        known.update(labels[key])
        known.update(event.get("release",{}))
        for parent in dict.fromkeys(event.get("parents",[])):
            if parent not in events:
                missing.append([parent,key])
            elif parent not in chosen:
                truncated.append([parent,key])
            else:
                links.append((parent,key))
                children[parent].add(key)
        for kind in event.get("release",{}):
            labels[key].pop(kind,None)
    # Monotone sets converge even if the fixture contains recursive dependencies.
    from collections import deque
    pending = deque(labels)
    queued = set(pending)
    while pending:
        source = pending.popleft()
        queued.remove(source)
        for target in children[source]:
            for kind,origins in labels[source].items():
                if kind in events[target].get("release",{}):
                    continue
                current = labels[target].setdefault(kind,set())
                if not origins.issubset(current):
                    current.update(origins)
                    if target not in queued:
                        pending.append(target)
                        queued.add(target)
    from .graph_review import clusters
    reverse = {key:set() for key in chosen}
    for a,b in links:
        reverse[b].add(a)
    cycles = sorted(clusters({k:children[k] for k in chosen},reverse))
    visible = {key for key in chosen if not label or label in labels[key]}
    flow, spans = Counter(),defaultdict(list)
    rows, failures, transfers = [],[],[]
    for key in ordered:
        if key not in chosen:
            continue
        event = events[key]
        if "expect" in event and set(event["expect"])!=set(labels[key]):
            failures.append(dict(id=key,expected=sorted(event["expect"]),observed=sorted(labels[key])))
        if key not in visible:
            continue
        for kind in labels[key]:
            spans[kind].append(event["ms"])
        rows.append(dict(id=key,server=event["server"],field=event["field"],ms=event["ms"],
                         note=event.get("note",""),release=event.get("release",{}),
                         bookmarked=key in data.get("bookmarks",[]),
                         origins={k:sorted(v) for k,v in labels[key].items()},
                         contributors={p:sorted(labels[p]) for p in event.get("parents",[]) if p in labels},
                         fan_out=len(children[key])))
    for a,b in links:
        if a in visible and b in visible:
            src,dst = events[a],events[b]
            for kind in labels[a]:
                flow[(kind,dst.get("class",dst["server"]))]+=1
            if src["server"] != dst["server"]:
                transfers.append(dict(source=a,target=b,ms=dst["ms"]))
    result = dict(dictionary=dictionary,unknown=sorted(known-dictionary.keys()),
                  events=rows,missing=missing,truncated=truncated,loops=cycles,transfers=transfers,
                  observed_ms={k:max(v)-min(v) for k,v in spans.items()},
                  matrix=[dict(label=k,destination=d,count=n) for (k,d),n in sorted(flow.items())],
                  failures=failures,links=[[a,b] for a,b in links if a in visible and b in visible])
    if previous is not None:
        old = {tuple(edge) for edge in previous["links"]}
        new = {tuple(edge) for edge in result["links"]}
        result.update(added=sorted(new-old),removed=sorted(old-new))
    return result
