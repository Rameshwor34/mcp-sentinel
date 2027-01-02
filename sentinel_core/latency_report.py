"""Script-free, aggregate-only latency report for the desktop viewer."""

from collections import defaultdict
from html import escape
import math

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
summary{{font-weight:600;cursor:pointer}}:focus-visible{{outline:3px solid #007560;outline-offset:2px}}
</style></head><body><main><header><strong>MCP Sentinel · {label}</strong><h1>Gateway latency</h1>
<p>{total:,} measurements · {len(data):,} servers · {len(rows) - total:,} missing values excluded</p></header>
<section><p>Compare gateway decision times in milliseconds by server and four-hour UTC window across all selected dates.</p>
<input type="radio" name="pct" id="p50"><label for="p50">P50</label>
<input type="radio" name="pct" id="p95" checked><label for="p95">P95</label>
<input type="radio" name="pct" id="p99"><label for="p99">P99</label>
<div class="scroll" tabindex="0" role="region" aria-label="Latency table"><table aria-label="Gateway latency in milliseconds"><thead><tr><th scope="col">Server</th>{headers}<th scope="col">All hours</th></tr></thead><tbody>{"".join(body)}</tbody></table></div>
<div class="legend"><span class="l0">Under 5 ms</span><span class="l1">5 to &lt;20 ms</span><span class="l2">20 to &lt;100 ms</span><span class="l3">100 ms or more</span><span>— No data</span></div></section>
<details><summary>How to read this report</summary><p>P50 shows a typical observation. P95 and P99 highlight slower decisions. Each cell uses the nearest index to the percentile times the sample count minus one, as in Sentinel metrics. Small samples can make tail readings unstable. All hours combines the underlying observations. Colors are illustrative and do not indicate SLA violations. These measurements exclude upstream execution time.</p></details>
</main></body></html>"""
