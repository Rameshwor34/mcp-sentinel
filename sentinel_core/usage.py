"""Local tool-call accounting and aggregate decision reports."""

from collections import Counter, defaultdict
import csv
from html import escape
import io
import json

from .archive_review import reader


def unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate catalog field")
    return data


def usage(path, catalog=None):
    mapping = (
        json.loads(catalog.read_text(encoding="utf8"), object_pairs_hook=unique)
        if catalog
        else {}
    )
    if not isinstance(mapping, dict):
        raise ValueError
    for server, entry in mapping.items():
        if (
            not server.strip()
            or not isinstance(entry, dict)
            or set(entry) - {"unit", "micro_usd_per_allow"}
        ):
            raise ValueError
        rate = entry.get("micro_usd_per_allow", 0)
        if (
            type(rate) != int
            or rate < 0
            or not isinstance(entry.get("unit"), str)
            or not entry["unit"].strip()
        ):
            raise ValueError
    with reader(path) as db:
        measured = {
            r["server_id"]: dict(r)
            for r in db.execute("""
        SELECT server_id, count(*) AS calls, count(distinct nullif(agent_id,'')) AS agents,
        sum(case when decision='ALLOW' then 1 else 0 end) AS allowed,
        sum(case when decision='DENY' then 1 else 0 end) AS denied,
        sum(case when decision='REQUIRE_HITL' then 1 else 0 end) AS review
        FROM security_events WHERE method='tools/call' GROUP BY server_id""")
        }
    results = []
    for server in sorted(mapping.keys() | measured.keys()):
        entry = mapping.get(server, {})
        row = measured.get(
            server,
            dict(server_id=server, calls=0, agents=0, allowed=0, denied=0, review=0),
        )
        row.update(
            unit=entry.get("unit", ""),
            mapped=server in mapping,
            other=row["calls"] - row["allowed"] - row["denied"] - row["review"],
            micro_usd=row["allowed"] * entry.get("micro_usd_per_allow", 0),
        )
        results.append(row)
    return results


def csv_report(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(
        stream,
        fieldnames="unit mapped server_id calls agents allowed denied review other micro_usd".split(),
        lineterminator="\r\n",
    )
    writer.writeheader()
    for row in rows:
        safe = row.copy()
        for field in ("server_id", "unit"):
            value = safe[field]
            if value.lstrip("\ufeff \t\r\n").startswith(("=", "+", "-", "@")) or any(
                c in value for c in "\r\n\t"
            ):
                safe[field] = "'" + value
        writer.writerow(safe)
    return stream.getvalue()


def render(rows, demo=False, limited=False):
    counts = defaultdict(Counter)
    for r in rows:
        counts[str(r["server_id"])][str(r["decision"])] += 1

    def card(server, c):
        total = sum(c.values())
        values = [c[k] for k in ("ALLOW", "DENY", "REQUIRE_HITL")]
        values.append(total - sum(values))
        bar = "".join(
            f'<i class="c{i}" style="width:{n / total:.6%}"></i>'
            for i, n in enumerate(values)
        )
        stats = "".join(
            f'<span><i class="c{i}"></i>{label} <b>{n:,}</b></span>'
            for i, (label, n) in enumerate(
                zip(("Allow", "Deny", "Review", "Other"), values)
            )
        )
        return f"<details><summary>{escape(server)} &middot; {total:,} events<div>{bar}</div></summary><section>{stats}</section></details>"

    cards = "".join(
        card(s, counts[s])
        for s in sorted(counts, key=lambda s: (-counts[s]["DENY"], s))
    )
    label = "Fictional demonstration" if demo else "Selected events"
    if limited:
        label += " &middot; Partial source"
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Decision mix | MCP Sentinel</title>
<style>
body{{background:#0b1422;color:#eef6fc;font:16px/1.6 system-ui;margin:6vh auto;padding:0 5%;max-width:800px}}
header{{color:#70ead0;font-weight:650}}h1{{font-size:clamp(32px,6vw,58px);letter-spacing:-.045em;margin:20px 0 0}}
p{{color:#c1cee1}}details{{background:#14243a;border:1px solid #34445d;border-radius:14px;margin:14px 0;overflow-wrap:anywhere}}
summary{{cursor:pointer;padding:20px;font-weight:650}}summary:hover{{background:#1c314b}}div{{display:flex;height:10px;border-radius:6px;overflow:hidden;margin-top:14px}}
section{{display:flex;gap:16px;flex-wrap:wrap;padding:0 20px 18px}}span i{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}}
.c0{{background:#50d9c1}}.c1{{background:#ff8597}}.c2{{background:#ffd076}}.c3{{background:#a8b6d0}}
</style><header>MCP Sentinel &nbsp; / &nbsp; {label}</header>
<h1>Decision mix</h1><p>{len(rows):,} events across {len(counts)} servers, sorted by denial count. Expand a server to inspect its totals.</p>
{cards}<p>Policy decisions alone cannot confirm tool execution.</p></html>"""
