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

from sentinel_core.audit import AuditLedger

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
        latency = float(event.get("gateway_latency_ms", 0))
        if not math.isfinite(latency) or latency < 0:
            raise ValueError("invalid latency")
        row["gateway_latency_ms"] = latency
        clean.append(row)
    return clean, limited or len(rows) > LIMIT, ledger, demo


def verify_readonly(path):
    with reader(path) as db:
        result = AuditLedger.verify_connection(db)
    if not result.valid:
        return f"Broken chain at index {result.broken_at_index}"
    if not result.total_events:
        return "Empty ledger"
    return f"Chain intact across {result.total_events:,} events"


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
        self.limited = False
        self.generation = 0
        self.verifying = False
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
            fill="x", padx=20, pady=14
        )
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
                "DENY": "explicit_tool_deny",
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

    def render(self):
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
                    value
                    if self.sort == "gateway_latency_ms"
                    else str(value).casefold()
                )

            self.filtered.sort(key=key, reverse=self.desc)
        self.tree.delete(*self.tree.get_children())
        for i, row in enumerate(self.filtered):
            self.tree.insert(
                "",
                "end",
                iid=str(i),
                values=list(row.values()),
                tags=(row["decision"],),
            )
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
                "Read-only   /   Enter opens a trace   /   Saved rows include trace IDs and event metadata"
            )

    def verify(self):
        if self.verifying or not self.path or not self.ledger:
            return
        generation, path = self.generation, self.path
        self.verifying = True
        self.verify_label.set("Checking all ledger entries...")
        self.verify_button.configure(state="disabled")
        queue = SimpleQueue()

        def worker():
            try:
                queue.put(verify_readonly(path))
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
                queue.put("Could not verify this ledger.")

        def poll():
            if queue.empty():
                self.root.after(50, poll)
                return
            self.verifying = False
            if self.ledger:
                self.verify_button.configure(state="normal")
            if generation == self.generation:
                self.verify_label.set(queue.get())

        Thread(target=worker, daemon=True).start()
        self.root.after(50, poll)

    def show_trace(self):
        import tkinter as tk
        from tkinter import ttk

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
            body.insert(
                "end",
                f"{i:02}   {event['ts']}   {event['decision']}   {event['gateway_latency_ms']:.2f} ms\n"
                f"     {event['server_id']} / {event['tool_name']}   {event['rule_id']}\n"
                f"     Event {event['event_id']}\n\n",
                "active" if event is row else "",
            )
        body.configure(state="disabled")
        body.see("chosen")
        body.focus_set()
        return window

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
