"""Read-only native Sentinel event viewer, with optional system Tk."""

from __future__ import annotations

import json
from html import escape
import math
import os
from pathlib import Path
import sqlite3
from queue import SimpleQueue
from threading import Thread
from collections import Counter

from sentinel_core.audit_monitor import inspect as inspect_ledger

from sentinel_core.archive_review import reader, timestamp

COLUMNS = {
    "ts": "Timestamp",
    "server_id": "Server",
    "tool_name": "Tool",
    "decision": "Decision",
    "rule_id": "Policy rule",
    "gateway_latency_ms": "Latency (ms)",
    "trace_id": "Trace",
    "event_id": "Event",
}
LIMIT = 5000

# Text stays local. A snapshot can select a known rule, never supply advice.
RULE_GUIDES = {
    "duplicate_request": (
        "Repeated request stopped",
        "Check the original operation's outcome before issuing a new key. A timeout can leave the outcome unknown.",
    ),
    "invalid_idempotency_key": (
        "Request key missing or invalid",
        "Send one Idempotency-Key header with 8 to 128 approved characters. Reuse the original key for retries.",
    ),
    "launch_approval_failed": (
        "Launch approval failed",
        "Compare the server ID, executable, arguments, working directory and pinned files with the reviewed launch. Check the trusted key before approving any changes.",
    ),
    "child_start_failed": (
        "Local server could not start",
        "Run proxy --preflight with the same command and environment options. Check the executable path and permissions.",
    ),
    "child_exit_failed": (
        "Local server exited unexpectedly",
        "Check required environment variables and the server exit code. Use --lifecycle with a new file for a supervised run.",
    ),
    "child_shutdown_timeout": (
        "Local server stopped after timeout",
        "The child stayed open after input ended. Check for pending writes before restarting the server.",
    ),
    "upstream_diagnostics_blocked": (
        "Failure details withheld",
        "The upstream reported an error. Sentinel blocked its diagnostic content. Check the event time and trace with the server owner before repeating the operation.",
    ),
    "upstream_timeout": (
        "Upstream timed out",
        "Check whether the operation completed before retrying. Compare server response times with the upstream socket timeout and inspect network health.",
    ),
    "upstream_response_unavailable": (
        "Upstream outcome unknown",
        "The response could not be delivered. Confirm the operation with the server owner before retrying a write. Check service health, response size and HTTP framing.",
    ),
    "upstream_circuit_open": (
        "Upstream paused",
        "Check upstream health and recent transport failures. After 30 seconds the gateway admits one recovery request.",
    ),
    "key_storage_unavailable": (
        "Key store unavailable",
        "Check SQLite permissions, free space and database availability before resuming calls.",
    ),
    "key_capacity": (
        "Key store full",
        "Wait for earlier reservations to expire and review call volume. Preserve active reservations.",
    ),
    "emergency_read_only": (
        "Write freeze active",
        "Check the incident status. Only reviewed read-only tools with a confirmed manifest can run during a freeze.",
    ),
    "tool_manifest_required": (
        "Tool definition unconfirmed",
        "Refresh tools/list in this session. Compare the returned definition and SHA-256 with the reviewed policy and stored pin.",
    ),
    "tool_argument_constraint": (
        "Argument outside policy",
        "Check required arguments, value types, permitted choices and numeric limits in this server’s tool policy.",
    ),
    "unexpected_tool_argument": (
        "Unexpected argument",
        "Compare the caller’s argument names with the approved fields. Ask the tool owner to review any new inputs.",
    ),
    "manifest_drift_detected": (
        "Manifest pin check failed",
        "Compare the tool description and input schema with the approved version. Confirm the publisher and review changes before replacing a pin.",
    ),
    "policy_unavailable": (
        "Policy could not load",
        "Check file permissions, JSON settings and any configured signature. Restore a verified policy before retrying.",
    ),
    "tainted_sink_hitl": (
        "Human review required",
        "Follow the trace back to the untrusted input. Confirm the intended action and destination with the approver.",
    ),
    "sensitive_path_access": (
        "Sensitive path requested",
        "Check which file the task needs. Keep credential stores private and use an approved workspace file.",
    ),
    "explicit_tool_deny": (
        "Tool explicitly denied",
        "Check the denied tools for this server and the tool name. Ask the policy owner to review the request.",
    ),
    "default_deny_unlisted_tool": (
        "Tool outside allowlist",
        "Verify the server and tool names. Request a scoped permission review if the task requires access.",
    ),
    "policy_allow": (
        "Policy allowed the call",
        "Review the trace for the outcome. Permission to run a tool does not establish that it completed successfully.",
    ),
    "schema_validation_failed": (
        "Input schema mismatch",
        "Compare the caller’s argument names, types and required fields with the reviewed input schema.",
    ),
    "exceeds_notional_cap": (
        "Order limit exceeded",
        "Confirm the requested amount, currency and applicable limit with the authorized reviewer.",
    ),
    "canary_tool_triggered": (
        "Decoy tool requested",
        "Preserve the trace and notify the incident team. Review earlier calls for unexpected instructions.",
    ),
    "egress_ssrf_blocked": (
        "Destination blocked",
        "Check the requested destination against the approved network scope. Refer unexpected destinations to the network owner.",
    ),
    "ai_payload_blocked": (
        "Content inspection blocked the call",
        "Identify the input source and review the tool sequence for unexpected instructions before retrying.",
    ),
}


def rule_guide(rule_id):
    return RULE_GUIDES.get(
        rule_id,
        (
            "Review recorded decision",
            "Check the recorded rule against the policy active at the time. Use the trace to inspect related calls.",
        ),
    )


def read_events(path):
    return _read_events(path)[:2]


def _read_events(path):
    ledger = demo = limited = False
    with path.open("rb") as stream:
        if stream.read(16) == b"SQLite format 3\x00":
            ledger = True
            with reader(path) as db:
                rows = [
                    dict(row)
                    for row in db.execute(
                        f"SELECT {','.join(COLUMNS)} FROM security_events ORDER BY seq DESC LIMIT ?",
                        (LIMIT + 1,),
                    )
                ]
        else:
            if os.fstat(stream.fileno()).st_size > 16 * 1024 * 1024:
                raise ValueError("snapshot exceeds 16 MiB")
            stream.seek(0)
            snapshot = json.load(stream)
            rows = snapshot["events"]
            demo = snapshot.get("demo") is True
            limited = snapshot.get("limited") is True
    if not isinstance(rows, list):
        raise ValueError("invalid events")
    clean = []
    for event in rows[:LIMIT]:
        if not isinstance(event, dict) or not event.get("tool_name"):
            raise ValueError("invalid event")
        timestamp(event["ts"])
        row = {k: event.get(k, "") for k in COLUMNS}
        if any(
            not isinstance(v, (str, int, float)) or len(str(v)) > 2048
            for v in row.values()
        ):
            raise ValueError("invalid event fields")
        if row["gateway_latency_ms"] == "":
            clean.append(row)
            continue
        latency = float(event["gateway_latency_ms"])
        if not math.isfinite(latency) or latency < 0:
            raise ValueError("invalid latency")
        row["gateway_latency_ms"] = latency
        clean.append(row)
    return clean, limited or len(rows) > LIMIT, ledger, demo


def verification_label(report):
    if report["status"] == "checkpoint_mismatch":
        return "Saved checkpoint does not match"
    if report["status"] == "history_changed":
        return "History changed since last check"
    if report["status"] == "broken":
        return f"Broken chain at index {report['broken_index']}"
    if not report["events"]:
        return "Empty ledger"
    return f"Chain intact across {report['events']:,} events"


def verify_readonly(path):
    return verification_label(inspect_ledger(path)[0])


def trace_rows(rows, trace):
    if not trace:
        return []
    return sorted(
        (r for r in rows if r["trace_id"] == trace), key=lambda r: timestamp(r["ts"])
    )


def incident_report(events, demo=False, limited=False):
    """Self-contained print view with no scripts, requests or argument fields."""

    def field(row, key):
        return escape(str(row.get(key, "")))

    if (
        not events
        or not events[0].get("trace_id")
        or any(row.get("trace_id") != events[0]["trace_id"] for row in events)
    ):
        raise ValueError("A single trace is required")
    rows = trace_rows(events, events[0]["trace_id"])
    counts = Counter(row["decision"] for row in rows)
    summary = f"{len(rows)} events / {counts['DENY']} denied / {counts['REQUIRE_HITL']} require review"
    timeline = "".join(
        f"""<tr><td>{field(row, "ts")}<small>{field(row, "event_id")}</small></td>
        <td>{field(row, "tool_name")}<small>{field(row, "server_id")}</small></td>
        <td>{field(row, "decision")}<small>{field(row, "rule_id")}</small></td>
        <td>{field(row, "gateway_latency_ms")}</td></tr>"""
        for row in rows
    )
    scope = "Fictional demonstration" if demo else "Loaded event metadata"
    if limited:
        scope += " / Source exceeds the 5,000 row viewer limit"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>MCP Sentinel | Incident review</title><style>
body{{max-width:920px;margin:3rem auto;padding:0 4%;font:16px/1.5 system-ui;color:#102731;overflow-wrap:anywhere}}
header{{border-top:5px solid #006754;padding-top:1rem;color:#006754;font-weight:bold}}
h1{{font-size:2.3rem;margin:.5rem 0}}h2{{margin:2rem 0 .4rem}}
table{{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.9rem}}
td,th{{text-align:left;vertical-align:top;padding:.65rem .3rem;border-bottom:1px solid #b0c6ce}}
tr{{break-inside:avoid}}th:last-child{{width:13%}}small{{display:block;color:#425c66}}
[contenteditable]{{padding:.7rem;min-height:2rem;border:1px solid #9eb6bd;white-space:pre-wrap}}
[contenteditable]:focus{{outline:3px solid #006754}}
@media print{{body{{font-size:10pt;margin:0;padding:0}}.help{{display:none}}h2{{break-after:avoid}}}}
</style></head><body>
<header>MCP Sentinel / {scope}</header><h1>Incident review</h1>
<p>Trace <bdi>{field(rows[0], "trace_id")}</bdi></p><p>{summary}</p>
<small>Only matching rows in the loaded data are included. This report does not verify completeness or establish a root cause.</small>
<p class="help">Edit the notes below, then use your browser's Print or Save as PDF. Reloading discards edits.</p>
<h2>Impact and root cause</h2><div contenteditable="plaintext-only" role="textbox" aria-label="Impact and root cause">Under investigation</div>
<h2>Remediation and owner</h2><div contenteditable="plaintext-only" role="textbox" aria-label="Remediation and owner">Pending review</div>
<h2>Timeline</h2><table><thead><tr><th>Time / event</th><th>Tool / server</th><th>Decision / rule</th><th>ms</th></tr></thead>
<tbody>{timeline}</tbody></table></body></html>"""


def alert_groups(rows):
    groups = []
    active = {}
    for row in sorted(rows, key=lambda r: timestamp(r["ts"])):
        if row["decision"] not in ("DENY", "REQUIRE_HITL"):
            continue
        key = tuple(row[k] for k in ("server_id", "tool_name", "decision", "rule_id"))
        group = active.get(key)
        if (
            not group
            or (timestamp(row["ts"]) - timestamp(group[-1]["ts"])).total_seconds() > 300
        ):
            group = active[key] = []
            groups.append(group)
        group.append(row)
    return sorted(groups, key=lambda g: timestamp(g[-1]["ts"]), reverse=True)


def alert_report(rows, demo=False, limited=False):
    groups = alert_groups(rows)
    counts = Counter(g[0]["decision"] for g in groups)
    cards = []
    for group in groups:
        row = group[0]
        title, advice = rule_guide(row["rule_id"])
        kind = "deny" if row["decision"] == "DENY" else "review"

        def show(value):
            return escape(str(value))

        timeline = "".join(
            f"<li><time>{timestamp(r['ts']).isoformat()}</time> · Event {show(r['event_id'])} · Trace {show(r['trace_id'])}</li>"
            for r in group
        )
        cards.append(f"""<details class="{kind}"><summary><b>{show(title)}</b> · {len(group)} alerts
        <span>{show(row["server_id"])} / {show(row["tool_name"])} · {show(row["decision"])}</span>
        <small>Latest {timestamp(group[-1]["ts"]).isoformat()}</small></summary>
        <code>{show(row["rule_id"])}</code><p>{show(advice)}</p><ol>{timeline}</ol></details>""")
    scope = "Fictional demonstration" if demo else "Filtered event metadata"
    if limited:
        scope += " · Source truncated at 5,000 rows"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Alert groups | MCP Sentinel</title>
<style>
body{{background:#edf5f4;color:#102731;max-width:850px;margin:3rem auto;padding:0 5%;font:16px/1.55 system-ui;overflow-wrap:anywhere}}
header{{color:#006754;font-weight:700}}h1{{font-size:clamp(2rem,5vw,3rem);letter-spacing:-.04em;margin:.5rem 0}}
details{{background:white;border-radius:10px;border-left:5px solid #a34228;padding:1rem 1.25rem;margin:12px 0}}
.review{{border-color:#bf8005}}summary,label{{cursor:pointer}}span,small{{display:block;color:#47616c}}
code{{display:block;color:#006754;margin-top:1rem}}li{{margin:.4rem 0}}
input{{accent-color:#006754}}label{{display:inline-block;padding:8px 10px;margin:4px;border:1px solid #a8c6bf;border-radius:8px}}
input:checked+label{{background:#063c38;color:white}}#deny:checked~.review,#review:checked~.deny{{display:none}}
</style></head><body><header>MCP Sentinel / {scope}</header>
<h1>{sum(map(len, groups))} alerts in {len(groups)} groups</h1>
<p>Events with the same server, tool, decision and rule stay together until a gap exceeds five minutes. Open a group to review guidance and individual events in UTC.</p>
<input type="radio" name="type" id="all" checked><label for="all">All groups</label>
<input type="radio" name="type" id="deny"><label for="deny">Denied ({counts["DENY"]})</label>
<input type="radio" name="type" id="review"><label for="review">Review ({counts["REQUIRE_HITL"]})</label>
{"".join(cards)}</body></html>"""


class Viewer:
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk

        self.root = root
        self.path = None
        self.demo = False
        self.ledger = False
        self.rows = []
        self.filtered = []
        self.rule_rows = {}
        self.limited = False
        self.generation = 0
        self.verifying = False
        self.checkpoints = {}
        self.sort = None
        self.desc = False
        root.title("MCP Sentinel | Event viewer")
        root.geometry("1140x740")
        root.minsize(720, 510)
        bg = "#07171f"
        fg = "#edf6f5"
        accent = "#69f6c2"
        root.configure(bg=bg)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#0e242e",
            foreground=fg,
            fieldbackground="#0e242e",
            rowheight=30,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading", background="#21404b", foreground=fg, padding=8
        )
        style.map("Treeview.Heading", background=[("active", "#335962")])
        style.map(
            "Treeview",
            background=[("selected", "#156657")],
            foreground=[("selected", "white")],
        )
        style.configure("TButton", padding=7, background=accent, foreground=bg)
        top = tk.Frame(root, bg=bg)
        top.pack(fill="x", padx=20, pady=15)
        tk.Label(
            top, text="MCP Sentinel", font=("Segoe UI", 19, "bold"), bg=bg, fg=accent
        ).pack(side="left")
        menu = tk.Menu(root)
        checks_menu = tk.Menu(menu, tearoff=False)
        checks_menu.add_command(label="Save checkpoint...", command=lambda: self.checkpoint_dialog(True))
        checks_menu.add_command(label="Compare checkpoint...", command=lambda: self.checkpoint_dialog(False))
        checks_menu.add_command(label="Find event by ID...", accelerator="Ctrl+G", command=self.find_event)
        root.bind("<Control-g>", lambda event: self.find_event())
        menu.add_cascade(label="Ledger", menu=checks_menu)
        root.configure(menu=menu)
        for label, callback in [
            ("Save selection", self.save),
            ("Refresh", self.reload),
            ("Open file", self.choose),
            ("Try demo", self.load_demo),
        ]:
            ttk.Button(top, text=label, command=callback).pack(side="right", padx=4)
        self.summary = tk.StringVar(
            value="Open a Sentinel SQLite ledger or a JSON snapshot to begin."
        )
        tk.Label(
            root,
            textvariable=self.summary,
            anchor="w",
            bg=bg,
            fg=fg,
            font=("Segoe UI", 11),
        ).pack(fill="x", padx=20)
        cards = tk.Frame(root, bg=bg)
        cards.pack(fill="x", padx=20, pady=(13, 0))
        self.metrics = {}
        for index, (key, title, color) in enumerate(
            [
                ("All decisions", "Events", fg),
                ("ALLOW", "Allowed", accent),
                ("DENY", "Denied", "#ffa099"),
                ("REQUIRE_HITL", "Review", "#ffd582"),
            ]
        ):
            cards.columnconfigure(index, weight=1, uniform="metric")
            card = tk.Button(
                cards,
                anchor="w",
                justify="left",
                text=title + "  0",
                font=("Segoe UI", 11, "bold"),
                padx=12,
                pady=10,
                bg="#102d38",
                fg=color,
                activebackground="#164c50",
                activeforeground=fg,
                relief="flat",
                cursor="hand2",
                command=lambda key=key: self.decision.set(key),
            )
            card.grid(row=0, column=index, padx=(0, 5), sticky="ew")
            self.metrics[key] = (title, card)
        checks = tk.Frame(root, bg=bg)
        checks.pack(fill="x", padx=20, pady=(10, 0))
        self.verify_label = tk.StringVar(
            value="Open a SQLite ledger to check the chain."
        )
        self.verify_button = ttk.Button(
            checks, text="Verify ledger", command=self.verify, state="disabled"
        )
        self.verify_button.pack(side="left")
        tk.Label(checks, textvariable=self.verify_label, bg=bg, fg=fg).pack(
            side="left", padx=10
        )
        ttk.Button(checks, text="Decision mix", command=self.save_mix).pack(side="right", padx=6)
        ttk.Button(checks, text="Latency map", command=self.save_latency).pack(
            side="right"
        )
        ttk.Button(checks, text="Save alert groups", command=self.save_groups).pack(
            side="right", padx=6
        )
        ttk.Button(checks, text="View trace", command=self.show_trace).pack(
            side="right"
        )
        bar = tk.Frame(root, bg=bg)
        bar.pack(fill="x", padx=20, pady=16)
        tk.Label(bar, text="Search", bg=bg, fg=fg).pack(side="left", padx=(0, 8))
        self.search = tk.StringVar()
        self.decision = tk.StringVar(value="All decisions")
        self.query = ttk.Entry(bar, textvariable=self.search)
        self.query.pack(side="left", expand=True, fill="x")
        ttk.Combobox(
            bar,
            textvariable=self.decision,
            values=["All decisions", "ALLOW", "DENY", "REQUIRE_HITL"],
            state="readonly",
        ).pack(side="right", padx=8)
        table = tk.Frame(root, bg=bg)
        table.pack(expand=True, fill="both", padx=20)
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(
            table, columns=list(COLUMNS), show="headings", selectmode="browse"
        )
        for k, name in COLUMNS.items():
            self.tree.heading(k, text=name, command=lambda key=k: self.order(key))
            self.tree.column(
                k, width=205 if k in ("ts", "rule_id") else 150, stretch=False
            )
        self.tree.bind(
            "<Double-1>",
            lambda e: self.show_trace() if self.tree.identify_row(e.y) else None,
        )
        self.tree.bind("<Return>", lambda e: self.show_trace())
        for key, color in [
            ("DENY", "#ffaaa5"),
            ("REQUIRE_HITL", "#ffd582"),
            ("ALLOW", "#9eebd2"),
        ]:
            self.tree.tag_configure(key, foreground=color)
        self.tree.grid(row=0, column=0, sticky="nsew")
        for axis, orient, row, col in [
            ("x", "horizontal", 1, 0),
            ("y", "vertical", 0, 1),
        ]:
            scroll = ttk.Scrollbar(
                table, orient=orient, command=getattr(self.tree, axis + "view")
            )
            scroll.grid(row=row, column=col, sticky="nsew")
            self.tree.configure(**{axis + "scrollcommand": scroll.set})
        self.info = tk.StringVar(
            value="Read-only   /   Ctrl+O to open   /   Ctrl+F to search   /   F5 to refresh"
        )
        tk.Label(root, textvariable=self.info, bg=bg, fg="#bad2dd", anchor="w").pack(
            side="bottom", fill="x", padx=20, pady=8, before=table
        )
        panel = tk.Frame(root, bg="#102d38", padx=12, pady=8)
        panel.pack(side="bottom", fill="x", padx=20, pady=(8, 0), before=table)
        panel.columnconfigure(0, weight=1)
        self.guide_title = tk.StringVar()
        self.guide_text = tk.StringVar()
        self.rule_count = tk.StringVar()
        tk.Label(
            panel,
            textvariable=self.guide_title,
            bg="#102d38",
            fg=accent,
            font=("Segoe UI", 11, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew")
        tk.Label(
            panel,
            textvariable=self.rule_count,
            bg="#102d38",
            fg=fg,
        ).grid(row=0, column=1, padx=8)
        self.previous_rule = ttk.Button(
            panel, text="Previous", command=lambda: self.move_related(-1)
        )
        self.previous_rule.grid(row=0, column=2, padx=4)
        self.next_rule = ttk.Button(
            panel, text="Next", command=lambda: self.move_related(1)
        )
        self.next_rule.grid(row=0, column=3)
        guide = tk.Label(
            panel,
            textvariable=self.guide_text,
            bg="#102d38",
            fg=fg,
            justify="left",
            anchor="w",
            wraplength=610,
        )
        guide.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(4, 0))
        panel.bind(
            "<Configure>", lambda e: guide.configure(wraplength=max(160, e.width - 32))
        )
        self.tree.bind("<<TreeviewSelect>>", self.update_guide)
        self.update_guide()
        root.bind("<F3>", lambda e: self.move_related(1))
        root.bind("<Shift-F3>", lambda e: self.move_related(-1))
        root.bind("<Control-o>", lambda e: self.choose())
        root.bind("<Control-f>", lambda e: self.query.focus_set())
        root.bind("<F5>", lambda e: self.reload())
        for variable in (self.search, self.decision):
            variable.trace_add("write", lambda *_: self.render())

    def choose(self):
        from tkinter import filedialog

        name = filedialog.askopenfilename(title="Open ledger or snapshot")
        if name:
            self.load(Path(name))

    def load_demo(self):
        from sentinel_core.trends import fixture

        self.generation += 1
        self.demo = True
        self.path = None
        self.ledger = False
        self.limited = False
        self.rows = []
        for row in reversed(fixture()["rows"]):
            row["event_id"] = "demo-" + row["event_id"]
            if (
                row["decision"] == "ALLOW"
                and row["seq"] % 12 == 1
                and row["tool_name"] == "write"
            ):
                row["decision"] = "REQUIRE_HITL"
            row["rule_id"] = {
                "ALLOW": "policy_allow",
                "DENY": (
                    "emergency_read_only"
                    if row["tool_name"] == "write"
                    else "tool_manifest_required"
                ),
                "REQUIRE_HITL": "tainted_sink_hitl",
            }[row["decision"]]
            self.rows.append({k: row[k] for k in COLUMNS})
        self.verify_button.configure(state="disabled")
        self.verify_label.set("Fictional data. No ledger is connected.")
        self.search.set("")
        self.decision.set("All decisions")
        self.render()

    def reload(self):
        if self.demo and not self.path:
            self.load_demo()
        elif self.path:
            self.load(self.path)
        else:
            self.choose()

    def load(self, path):
        try:
            rows, limited, ledger, demo = _read_events(path)
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
            sqlite3.Error,
        ):
            self.info.set(
                "Could not read that file. Check the event format, permissions and size."
            )
            return False
        self.demo = demo
        self.generation += 1
        self.path, self.rows, self.limited = path, rows, limited
        self.ledger = ledger
        self.verify_button.configure(
            state="normal" if ledger and not self.verifying else "disabled"
        )
        self.verify_label.set(
            "Chain unchecked"
            if ledger
            else "Snapshot only. Chain verification requires the original ledger."
        )
        self.render()
        return True

    def order(self, key):
        self.desc = self.sort == key and not self.desc
        self.sort = key
        self.render()

    def related(self):
        selected = self.tree.selection()
        if not selected:
            return [], 0
        index = int(selected[0])
        rule = self.filtered[index]["rule_id"]
        group = self.rule_rows.get(rule, [])
        return group, group.index(index) if group else 0

    def update_guide(self, event=None):
        group, position = self.related()
        if self.tree.selection():
            row = self.filtered[int(self.tree.selection()[0])]
            title, advice = rule_guide(row["rule_id"])
        else:
            title = "Decision guide"
            advice = "Select an event to see the policy guidance. Use F3 or Shift+F3 to move between visible events with the same rule."
        self.guide_title.set(title)
        self.guide_text.set(advice)
        self.rule_count.set(
            f"Same rule   {position + 1:,} of {len(group):,}" if group else ""
        )
        for button in (self.previous_rule, self.next_rule):
            button.configure(state="normal" if len(group) > 1 else "disabled")

    def move_related(self, step):
        group, position = self.related()
        if len(group) > 1:
            target = str(group[(position + step) % len(group)])
            self.tree.selection_set(target)
            self.tree.focus(target)
            self.tree.see(target)
            self.tree.focus_set()
        return "break"

    def render(self):
        selection = self.tree.selection()
        active = self.filtered[int(selection[0])] if selection else None
        query = self.search.get().casefold().strip()
        decision = self.decision.get()
        matches = [
            row
            for row in self.rows
            if not query or any(query in str(v).casefold() for v in row.values())
        ]
        counts = Counter(r["decision"] for r in matches)
        counts["All decisions"] = len(matches)
        for key, (title, button) in self.metrics.items():
            button.configure(
                text=f"{title}   {counts[key]:,}",
                bg="#19544f" if key == decision else "#102d38",
            )
        self.filtered = [
            row
            for row in matches
            if decision == "All decisions" or row["decision"] == decision
        ]
        if self.sort:

            def key(row):
                value = row[self.sort]
                if self.sort == "ts":
                    return timestamp(value)
                return (
                    (value if value != "" else -1)
                    if self.sort == "gateway_latency_ms"
                    else str(value).casefold()
                )

            self.filtered.sort(key=key, reverse=self.desc)
        self.tree.delete(*self.tree.get_children())
        self.rule_rows.clear()
        for i, row in enumerate(self.filtered):
            if isinstance(row["rule_id"], str) and row["rule_id"].strip():
                self.rule_rows.setdefault(row["rule_id"], []).append(i)
            self.tree.insert(
                "",
                "end",
                iid=str(i),
                values=list(row.values()),
                tags=(row["decision"],),
            )
            if row is active:
                self.tree.selection_set(str(i))
                self.tree.focus(str(i))
        if self.tree.selection():
            self.tree.see(self.tree.selection()[0])
        self.update_guide()
        for key, title in COLUMNS.items():
            self.tree.heading(
                key,
                text=title
                + (("  v" if self.desc else "  ^") if self.sort == key else ""),
            )
        if self.path or self.demo:
            source = "Fictional demo" if self.demo else self.path.name
            self.summary.set(
                f"{source}   /   {len(self.filtered):,} of {len(self.rows):,} events"
                + ("   /   Source truncated at 5,000" if self.limited else "")
            )
            self.info.set(
                "Enter opens a trace   /   F3 and Shift+F3 follow a rule   /   Exports include event and trace IDs"
            )

    def checkpoint_dialog(self, save):
        from tkinter import filedialog

        if not self.ledger or self.verifying:
            self.info.set("Open a SQLite ledger and wait for any current check to finish.")
            return
        if save:
            name = filedialog.asksaveasfilename(title="Save a new Merkle checkpoint", defaultextension=".json", confirmoverwrite=False)
        else:
            name = filedialog.askopenfilename(title="Compare with a trusted Merkle checkpoint")
        if name:
            if save:
                self.verify(export=Path(name))
            else:
                self.verify(anchor_path=Path(name))

    def verify(self, *, export=None, anchor_path=None):
        if self.verifying or not self.path or not self.ledger:
            return
        generation, path = self.generation, self.path
        previous = self.checkpoints.get(path)
        self.verifying = True
        self.verify_label.set("Checking all ledger entries...")
        self.verify_button.configure(state="disabled")
        queue = SimpleQueue()

        def worker():
            try:
                from sentinel_core.audit_monitor import load_checkpoint

                anchor = load_checkpoint(anchor_path) if anchor_path else None
                report, checkpoint = inspect_ledger(path, previous, anchor=anchor, export=export)
                message = verification_label(report)
                if checkpoint and export:
                    message = "Checkpoint saved"
                elif checkpoint and anchor:
                    message = f"Matched first {anchor['events']:,} entries"
                queue.put((message, checkpoint))
            except (
                OSError,
                ValueError,
                TypeError,
                KeyError,
                IndexError,
                RecursionError,
                OverflowError,
                sqlite3.Error,
            ):
                queue.put(("Check ledger and checkpoint files." if export or anchor_path else "Could not verify this ledger.", None))

        def poll():
            if queue.empty():
                self.root.after(50, poll)
                return
            self.verifying = False
            if self.ledger:
                self.verify_button.configure(state="normal")
            if generation == self.generation:
                message, checkpoint = queue.get()
                if checkpoint:
                    self.checkpoints[path] = checkpoint
                self.verify_label.set(message)

        Thread(target=worker, daemon=True).start()
        self.root.after(50, poll)

    def find_event(self):
        from tkinter.simpledialog import askstring

        value = askstring("Find event", "Exact event ID in the loaded data", parent=self.root)
        if not value or not value.strip():
            return
        matches = [row for row in self.rows if str(row["event_id"]) == value.strip()]
        if len(matches) != 1:
            self.info.set("Duplicate event ID." if matches else "Event ID absent from loaded data.")
            return
        return self.show_trace(matches[0])

    def show_trace(self, row=None):
        import tkinter as tk
        from tkinter import ttk

        if row is None:
            selected = self.tree.selection()
            if not selected:
                self.info.set("Select an event with a trace ID.")
                return
            row = self.filtered[int(selected[0])]
        events = trace_rows(self.rows, row["trace_id"])
        if not events:
            self.info.set("This event has no trace ID.")
            return
        window = tk.Toplevel(self.root, bg="#07171f")
        window.title("MCP Sentinel | Trace timeline")
        window.geometry("780x520")
        window.bind("<Escape>", lambda e: window.destroy())
        tk.Label(
            window,
            text=f"{len(events):,} loaded events   /   Earliest first   /   All decisions",
            bg="#07171f",
            fg="#69f6c2",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w", padx=18, pady=12)
        demo, limited = self.demo, self.limited

        def export():
            from tkinter import filedialog, messagebox

            name = filedialog.asksaveasfilename(
                parent=window,
                title="Save printable trace review",
                defaultextension=".html",
                confirmoverwrite=False,
            )
            if name:
                try:
                    with Path(name).open("x", encoding="utf8") as stream:
                        stream.write(incident_report(events, demo, limited))
                except OSError:
                    messagebox.showerror(
                        "Cannot export",
                        "Choose a new filename in a writable directory.",
                        parent=window,
                    )
                else:
                    status.set("Saved. Open the HTML file to add notes and print.")

        status = tk.StringVar(value="Includes server, tool and trace identifiers.")
        actions = tk.Frame(window, bg="#07171f")
        actions.pack(side="bottom", fill="x", padx=16, pady=12)
        ttk.Button(actions, text="Save printable review", command=export).pack(
            side="left"
        )
        tk.Label(actions, textvariable=status, fg="#edf6f5", bg="#07171f").pack(
            side="left", padx=10
        )
        scroll = ttk.Scrollbar(window)
        scroll.pack(side="right", fill="y")
        body = tk.Text(
            window,
            bg="#0e242e",
            fg="#edf6f5",
            font=("Consolas", 11),
            wrap="word",
            padx=18,
            pady=12,
            yscrollcommand=scroll.set,
            borderwidth=0,
        )
        scroll.config(command=body.yview)
        body.pack(expand=True, fill="both")
        body.tag_configure("active", background="#19544f")
        body.insert("end", f"Trace {row['trace_id']}\n\n")
        for i, event in enumerate(events, 1):
            if event is row:
                body.mark_set("chosen", "end-1c")
                body.mark_gravity("chosen", "left")
            duration = event["gateway_latency_ms"]
            latency = "unmeasured" if duration == "" else f"{duration:.2f} ms"
            body.insert(
                "end",
                f"{i:02}   {event['ts']}   {event['decision']}   {latency}\n"
                f"     {event['server_id']} / {event['tool_name']}   {event['rule_id']}\n"
                f"     Event {event['event_id']}\n\n",
                "active" if event is row else "",
            )
        body.configure(state="disabled")
        body.see("chosen")
        body.focus_set()
        return window

    def save_latency(self):
        from sentinel_core.latency_report import render
        self.save_report(render, "latency map")

    def save_mix(self):
        from sentinel_core.usage import render
        self.save_report(render, "decision mix")

    def save_report(self, render, label):
        from tkinter import filedialog

        if not self.filtered:
            self.info.set("No events selected.")
            return
        name = filedialog.asksaveasfilename(
            title=f"Save {label} with server names",
            defaultextension=".html",
            confirmoverwrite=False,
        )
        if name:
            try:
                with Path(name).open("x", encoding="utf8") as stream:
                    stream.write(render(self.filtered, self.demo, self.limited))
            except OSError:
                self.info.set("Choose an unused filename in a writable folder.")
            else:
                self.info.set(
                    "Open the HTML report locally. Review server names before sharing."
                )

    def save_groups(self):
        from tkinter import filedialog

        if not any(
            row["decision"] in ("DENY", "REQUIRE_HITL") for row in self.filtered
        ):
            self.info.set("No denied or review events in this selection.")
            return
        name = filedialog.asksaveasfilename(
            title="Save grouped alert metadata",
            defaultextension=".html",
            confirmoverwrite=False,
        )
        if name:
            try:
                with Path(name).open("x", encoding="utf8") as stream:
                    stream.write(alert_report(self.filtered, self.demo, self.limited))
            except OSError:
                self.info.set("Choose an unused filename in a writable folder.")
            else:
                self.info.set(
                    "Saved grouped alerts. Review identifiers before sharing."
                )

    def save(self):
        from tkinter import filedialog

        if not self.filtered:
            self.info.set("No events selected.")
            return
        name = filedialog.asksaveasfilename(
            title="Create a new event snapshot",
            defaultextension=".json",
            confirmoverwrite=False,
        )
        if name:
            try:
                with Path(name).open("x", encoding="utf8") as stream:
                    json.dump(
                        {
                            "events": self.filtered,
                            "demo": self.demo,
                            "limited": self.limited,
                        },
                        stream,
                    )
            except OSError:
                self.info.set("Choose an unused filename in a writable folder.")
            else:
                self.info.set("Saved the filtered events to " + Path(name).name)


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--demo", action="store_true", help="Use only fictional events")
    source.add_argument("--open", type=Path, help="Open a ledger or JSON snapshot")
    args = parser.parse_args(argv)
    try:
        import tkinter as tk
    except ImportError:
        raise SystemExit(
            "This viewer requires Python with Tk. The browser dashboard is available with sentinel ui."
        )
    try:
        root = tk.Tk()
    except tk.TclError:
        raise SystemExit("A graphical desktop with Tk is required.")
    viewer = Viewer(root)
    path = Path(
        os.environ.get("MCP_SENTINEL_DB") or Path.home() / ".sentinel" / "sentinel.db"
    )
    if args.demo:
        viewer.load_demo()
    elif args.open:
        viewer.load(args.open)
    elif path.is_file():
        viewer.load(path)
    root.mainloop()


if __name__ == "__main__":
    main()
