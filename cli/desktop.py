"""Read-only native Sentinel event viewer, with optional system Tk."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import sqlite3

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
    with path.open("rb") as stream:
        if stream.read(16) == b"SQLite format 3\x00":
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
            rows = json.load(stream)["events"]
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
    return clean, len(rows) > LIMIT


class Viewer:
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk

        self.root = root
        self.path = None
        self.rows = []
        self.filtered = []
        self.limited = False
        self.sort = None
        self.desc = False
        root.title("MCP Sentinel | Event viewer")
        root.geometry("1090x650")
        root.minsize(650, 420)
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

    def reload(self):
        if self.path:
            self.load(self.path)
        else:
            self.choose()

    def load(self, path):
        try:
            rows, limited = read_events(path)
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
        self.path, self.rows, self.limited = path, rows, limited
        self.render()
        return True

    def order(self, key):
        self.desc = self.sort == key and not self.desc
        self.sort = key
        self.render()

    def render(self):
        query = self.search.get().casefold().strip()
        decision = self.decision.get()
        self.filtered = [
            row
            for row in self.rows
            if (decision == "All decisions" or decision == row["decision"])
            and (not query or any(query in str(v).casefold() for v in row.values()))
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
        for row in self.filtered:
            self.tree.insert("", "end", values=list(row.values()))
        if self.path:
            self.summary.set(
                f"{self.path.name}   /   {len(self.filtered):,} of {len(self.rows):,} events"
                + ("   /   First 5,000 only" if self.limited else "")
            )
            self.info.set(
                "Read-only   /   Click a heading to sort   /   Saved rows include trace IDs and event metadata"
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
                    json.dump({"events": self.filtered}, stream)
            except OSError:
                self.info.set("Choose an unused filename in a writable folder.")
            else:
                self.info.set("Saved the filtered events to " + Path(name).name)


def main():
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
    if path.is_file():
        viewer.load(path)
    root.mainloop()


if __name__ == "__main__":
    main()
