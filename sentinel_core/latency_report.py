"""Script-free, aggregate-only latency report for the desktop viewer."""

from collections import defaultdict
from html import escape
import math
import json
from decimal import Decimal

from .archive_review import timestamp
from .metrics import _percentile


def aggregate(rows):
    buckets = defaultdict(lambda: [[] for _ in range(6)])
    for row in rows:
        value = row.get("gateway_latency_ms")
        if value in (None, ""):
            continue
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError("Invalid latency")
        hour = timestamp(row["ts"]).hour
        buckets[str(row["server_id"])][hour // 4].append(value)
    return dict(sorted(buckets.items()))


def budget(data, limit_ms, target_bp):
    """Whole-event budget for measured rows, using integer basis points."""
    if type(target_bp) is not int or not 1 <= target_bp <= 10000:
        raise ValueError("Target must be 1 to 10000 basis points")
    if (
        type(limit_ms) not in (float, int)
        or not math.isfinite(limit_ms)
        or limit_ms <= 0
    ):
        raise ValueError("Expected a positive latency threshold")
    servers = []
    for server, cells in data.items():
        total = sum(map(len, cells))
        slow = sum(v > limit_ms for cell in cells for v in cell)
        servers.append(dict(server=server, total=total, slow=slow))
    total = sum(s["total"] for s in servers)
    slow = sum(s["slow"] for s in servers)
    allowed = total * (10000 - target_bp) // 10000
    return dict(
        total=total,
        slow=slow,
        allowed=allowed,
        remaining=allowed - slow,
        met=slow <= allowed if total else None,
        servers=sorted(servers, key=lambda s: (-s["slow"], s["server"])),
    )


def budget_panel(data):
    if not data:
        return (
            "<section><h2>Latency budget</h2>No measured events to evaluate.</section>"
        )
    options = []
    panels = []
    for n, (limit, target) in enumerate(((5, 9500), (20, 9900), (100, 9990))):
        result = budget(data, limit, target)
        options.append(
            f'<input type="radio" name="goal" id="goal{n}" {"checked" if n == 1 else ""}><label for="goal{n}">{target / 100:g}% within {limit} ms</label>'
        )
        balance = result["remaining"]
        state = "remaining" if balance >= 0 else "over budget"
        slow = result["slow"]
        leaders = "".join(
            f"<li><b>{escape(r['server'] or '(unknown)')}</b> · {r['slow']:,} of {r['total']:,} slow</li>"
            for r in result["servers"][:5]
            if r["slow"]
        )
        panels.append(f"""<div class="goal g{n}"><div class="stats">
        <div><small>Slow decisions</small><b>{slow:,}</b></div>
        <div><small>Allowed by target</small><b>{result["allowed"]:,}</b></div>
        <div class="{"bad" if balance < 0 else "good"}"><small>Decisions {state}</small><b>{abs(balance):,}</b></div></div>
        {"<h3>Top contributors</h3><ol>" + leaders + "</ol>" if leaders else "<p>All measured decisions met this threshold.</p>"}</div>""")
    return f"""<section id="budget"><h2>Latency budget</h2>
    <p>Choose a sample target. A decision is slow when its gateway time exceeds the threshold. The allowance rounds down to whole events across the selection.</p>
    {"".join(options)}{"".join(panels)}
    <small>Based on recorded timings only. Missing events, outages and upstream execution are outside this calculation.</small></section>"""


def forecast(rows, daily_events, days, rate="0"):
    """Project uncompressed metadata JSONL volume at an explicit event rate."""
    if not rows or any(
        type(n) is not int or not 1 <= n <= 10**12 for n in (daily_events, days)
    ):
        raise ValueError("Expected rows, positive event volume and duration")
    import re

    if not re.fullmatch(r"[0-9]{1,8}(?:[.][0-9]{1,6})?", rate):
        raise ValueError("Expected a nonnegative decimal cost per GB")
    size = sum(
        len(json.dumps(row, separators=(",", ":"), ensure_ascii=True, allow_nan=False))
        + 1
        for row in rows
    )
    volume = (size * daily_events * days + len(rows) - 1) // len(rows)
    return dict(
        sample_events=len(rows),
        sample_bytes=size,
        daily_events=daily_events,
        days=days,
        projected_bytes=volume,
        usd_per_gb=rate,
        estimated_usd=format(Decimal(volume) * Decimal(rate) / 10**9, ".6f"),
    )


def volume_panel(rows):
    if not rows:
        return ""
    inputs = []
    panels = []
    for n, daily in enumerate((1000, 10000, 100000)):
        report = forecast(rows, daily, 30)
        inputs.append(
            f'<input type="radio" name="volume" id="v{n}" {"checked" if n == 1 else ""}><label for="v{n}">{daily:,} / day</label>'
        )
        panels.append(f"""<div class="stats forecast f{n}">
        <div><small>Bytes per event</small><b>{report["sample_bytes"] / len(rows):,.1f}</b></div>
        <div><small>Events in 30 days</small><b>{daily * 30:,}</b></div>
        <div class="good"><small>Projected volume</small><b>{report["projected_bytes"] / 1000000:,.2f} MB</b></div></div>""")
    return f"""<section id="volume"><h2>Plan log storage</h2>
    <p>Choose an average daily event count. The estimate uses the size of {len(rows):,} selected metadata records as compact JSON lines.</p>
    {"".join(inputs)}{"".join(panels)}
    <small>Decimal MB. Excludes raw arguments, database indexes, compression and replication. Actual storage depends on your event mix.</small></section>"""


def render(rows, demo=False, limited=False):
    data = aggregate(rows)
    total = sum(len(cell) for cells in data.values() for cell in cells)
    label = "Fictional demonstration" if demo else "Filtered desktop selection"
    if limited:
        label += " · Source truncated at 5,000 rows"

    def metric(values, pct):
        value = _percentile(values, pct)
        level = sum(value >= limit for limit in (5, 20, 100))
        return f'<span class="p{pct} l{level}">{value:.4g}</span>'

    def block(values):
        if not values:
            return '<td class="empty">—</td>'
        return (
            "<td>"
            + "".join(metric(values, p) for p in (50, 95, 99))
            + f"<small>n = {len(values)}</small></td>"
        )

    body = []
    for name, cells in data.items():
        values = [v for cell in cells for v in cell]
        body.append(
            '<tr><th scope="row">'
            + escape(name or "(unknown)")
            + "</th>"
            + "".join(block(c) for c in cells)
            + block(values)
            + "</tr>"
        )
    headers = "".join(
        f'<th scope="col">{h:02}–{h + 4:02}</th>' for h in range(0, 24, 4)
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Gateway latency | MCP Sentinel</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#edf4f4;color:#102731;font:16px/1.55 system-ui}}
main{{width:min(1120px,92%);margin:4vh auto}}header{{background:#07171f;border-radius:16px;padding:clamp(18px,4vw,40px);color:white}}
header strong{{color:#69f6c2;font-size:15px}}h1{{font-size:clamp(26px,5vw,48px);letter-spacing:-.05em;margin:12px 0}}header p{{margin:0}}
section{{background:white;border:1px solid #d5e1e3;border-radius:16px;margin:18px 0;padding:clamp(12px,2.6vw,32px)}}
label{{display:inline-block;padding:6px 10px;border-radius:6px;cursor:pointer}}input{{accent-color:#006754}}input:checked+label{{background:#006754;color:white}}
.scroll{{overflow:auto;margin-top:20px}}table{{width:100%;min-width:756px;table-layout:fixed;border-spacing:5px}}
td,th{{text-align:center;font-size:14px}}th:first-child{{width:19%;text-align:left;background:white;position:sticky;left:0;overflow-wrap:anywhere}}
td span{{display:none;font:600 16px/2 monospace;border-radius:5px}}small{{color:#47616c}}
#p50:checked~div .p50,#p95:checked~div .p95,#p99:checked~div .p99{{display:block}}
.l0{{background:#e1f7ef}}.l1{{background:#86dfc3}}.l2{{background:#ffdc91}}.l3{{background:#953921;color:white}}
.legend{{display:flex;flex-wrap:wrap;gap:8px;font-size:13px;margin-top:18px}}.legend span{{padding:4px 10px;border-radius:4px}}
.goal{{display:none}}#goal0:checked~.g0,#goal1:checked~.g1,#goal2:checked~.g2{{display:block}}
h2{{margin:0}}.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:20px 0}}
.stats div{{border:1px solid #d5e1e3;border-radius:10px;padding:14px}}.stats b{{display:block;font-size:26px}}.bad{{background:#fff0e8;color:#913b1f}}.good{{background:#e1f7ef;color:#00584a}}li{{overflow-wrap:anywhere}}
.stats.forecast{{display:none}}#v0:checked~.f0,#v1:checked~.f1,#v2:checked~.f2{{display:grid}}
summary{{font-weight:600;cursor:pointer}}:focus-visible{{outline:3px solid #007560;outline-offset:2px}}
</style></head><body><main><header><strong>MCP Sentinel · {label}</strong><h1>Gateway latency</h1>
<p>{total:,} measurements · {len(data):,} servers · {len(rows) - total:,} missing values excluded</p></header>
<section><p>Compare gateway decision times in milliseconds by server and four-hour UTC window across all selected dates.</p>
<input type="radio" name="pct" id="p50"><label for="p50">P50</label>
<input type="radio" name="pct" id="p95" checked><label for="p95">P95</label>
<input type="radio" name="pct" id="p99"><label for="p99">P99</label>
<div class="scroll" tabindex="0" role="region" aria-label="Latency table"><table aria-label="Gateway latency in milliseconds"><thead><tr><th scope="col">Server</th>{headers}<th scope="col">All hours</th></tr></thead><tbody>{"".join(body)}</tbody></table></div>
<div class="legend"><span class="l0">Under 5 ms</span><span class="l1">5 to &lt;20 ms</span><span class="l2">20 to &lt;100 ms</span><span class="l3">100 ms or more</span><span>— No data</span></div></section>
{budget_panel(data)}
{volume_panel(rows)}
<details><summary>How to read this report</summary><p>P50 shows a typical observation. P95 and P99 highlight slower decisions. Each cell uses the nearest index to the percentile times the sample count minus one, as in Sentinel metrics. Small samples can make tail readings unstable. All hours combines the underlying observations. Colors are illustrative and do not indicate SLA violations. These measurements exclude upstream execution time.</p></details>
</main></body></html>"""
