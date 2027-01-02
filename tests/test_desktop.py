import json
import pytest

from cli.desktop import Viewer, read_events, rule_guide, trace_rows, verify_readonly
from sentinel_core.audit import AuditLedger
from sentinel_core.models import SecurityEvent, Decision


def ledger(path):
    db = AuditLedger(path)
    for i, decision in enumerate([Decision.ALLOW, Decision.DENY]):
        db.append(
            SecurityEvent(
                str(i),
                "t",
                f"2025-05-01T01:0{i}:00Z",
                "agent",
                "server",
                "demo",
                "tools/call",
                decision,
                "rule",
                ["secret"],
                "",
                True,
                [],
                0,
                {"value": "secret"},
                1.5 + i,
            )
        )


def test_metadata_only(tmp_path):
    path = tmp_path / "events.db"
    ledger(path)
    original = path.read_bytes()
    rows, limited = read_events(path)
    assert not limited and rows[0]["decision"] == "DENY"
    assert "secret" not in json.dumps(rows)
    assert original == path.read_bytes()
    file = tmp_path / "snapshot.json"
    file.write_text(json.dumps({"events": rows * 2501}))
    assert read_events(file)[1]
    file.write_text(json.dumps({"events": [dict(rows[0], gateway_latency_ms=-2)]}))
    with pytest.raises(ValueError):
        read_events(file)


def test_window(tmp_path, monkeypatch):
    tk = pytest.importorskip("tkinter")
    from tkinter import filedialog

    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no graphical display")
    root.withdraw()
    try:
        viewer = Viewer(root)
        path = tmp_path / "events.db"
        ledger(path)
        assert viewer.load(path)
        assert viewer.verify_button.instate(["!disabled"])
        viewer.metrics["DENY"][1].invoke()
        assert [r["decision"] for r in viewer.filtered] == ["DENY"]
        from tkinter import simpledialog
        monkeypatch.setattr(simpledialog, "askstring", lambda *a, **kw: "0")
        found = viewer.find_event()
        assert found and viewer.decision.get() == "DENY"
        found.destroy()
        monkeypatch.setattr(simpledialog, "askstring", lambda *a, **kw: "absent")
        assert viewer.find_event() is None and "absent" in viewer.info.get()
        viewer.tree.selection_set("0")
        window = viewer.show_trace()
        body = next(w for w in window.winfo_children() if isinstance(w, tk.Text))
        text = body.get("1.0", "end")
        assert text.index("ALLOW") < text.index("DENY") and "secret" not in text
        assert body.tag_ranges("active")
        window.destroy()
        viewer.verify()
        import time

        until = time.monotonic() + 4
        while viewer.verifying and time.monotonic() < until:
            root.update()
            time.sleep(0.01)
        assert "intact across 2" in viewer.verify_label.get()
        saved = tmp_path / "checkpoint.json"
        monkeypatch.setattr(filedialog, "asksaveasfilename", lambda **kw: str(saved))
        monkeypatch.setattr(filedialog, "askopenfilename", lambda **kw: str(saved))
        for save, expected in [(True, "Checkpoint saved"), (False, "Matched first 2")]:
            viewer.checkpoint_dialog(save)
            until = time.monotonic() + 4
            while viewer.verifying and time.monotonic() < until:
                root.update()
                time.sleep(0.01)
            assert expected in viewer.verify_label.get()
        viewer.metrics["All decisions"][1].invoke()
        viewer.order("gateway_latency_ms")
        assert viewer.filtered[0]["decision"] == "ALLOW"
        viewer.decision.set("DENY")
        assert len(viewer.tree.get_children()) == 1
        viewer.search.set("missing")
        assert not viewer.filtered
        viewer.search.set("DEMO")
        output = tmp_path / "report.json"
        monkeypatch.setattr(filedialog, "asksaveasfilename", lambda **kw: str(output))
        viewer.save()
        assert read_events(output)[0] == viewer.filtered
        viewer.save()
        assert "unused" in viewer.info.get()
        assert not viewer.load(tmp_path / "missing")
        assert viewer.path == path
        viewer.reload()
        root.update()
        assert viewer.filtered[0]["decision"] == "DENY"
        viewer.verify()
        assert viewer.load(output)
        assert viewer.verify_button.instate(["disabled"])
        assert "Snapshot only" in viewer.verify_label.get()
        viewer.load_demo()
        assert len(viewer.rows) == 96 and viewer.demo
        assert viewer.verify_button.instate(["disabled"])
        viewer.decision.set("REQUIRE_HITL")
        assert len(viewer.filtered) == 8
        viewer.tree.selection_set("0")
        window = viewer.show_trace()
        output = tmp_path / "mix.html"
        viewer.save_mix()
        assert "8 events across" in output.read_text(encoding="utf8")
        output = tmp_path / "latency.html"
        viewer.save_latency()
        assert "8 measurements" in output.read_text(encoding="utf8")
        viewer.save_latency()
        assert "unused" in viewer.info.get()
        output = tmp_path / "alerts.html"
        viewer.save_groups()
        assert "Fictional demonstration" in output.read_text(encoding="utf8")
        output = tmp_path / "demo.json"
        viewer.save()
        assert viewer.load(output) and viewer.demo
        viewer.reload()
        assert len(viewer.rows) == 8
        assert viewer.load(path)
        output = tmp_path / "review.html"
        for parent in window.winfo_children():
            for button in parent.winfo_children():
                if (
                    button.winfo_class() == "TButton"
                    and button.cget("text") == "Save printable review"
                ):
                    button.invoke()
        assert "Fictional demonstration" in output.read_text(encoding="utf8")
    finally:
        root.destroy()


def test_readonly_integrity_and_timelines(tmp_path):
    import sqlite3
    from contextlib import closing

    path = tmp_path / "events.db"
    ledger(path)
    rows, _ = read_events(path)
    assert [
        r["event_id"] for r in trace_rows(rows + [dict(rows[0], trace_id="other")], "t")
    ] == ["0", "1"]
    assert trace_rows(rows, "") == []
    original = path.read_bytes()
    assert "intact" in verify_readonly(path)
    assert original == path.read_bytes()
    with closing(sqlite3.connect(path)) as db:
        db.execute("UPDATE security_events SET tool_name='changed' WHERE seq=1")
        db.commit()
    assert "Broken chain" in verify_readonly(path)


def test_printable_review(tmp_path):
    from cli.desktop import incident_report

    path = tmp_path / "db"
    ledger(path)
    rows, _ = read_events(path)
    rows[0].update(tool_name="<script>text</script>", args_redacted="secret")
    html = incident_report(rows, limited=True)
    assert "2 events / 1 denied" in html and "5,000" in html
    assert "<script>" not in html and "&lt;script&gt;" in html and "secret" not in html
    assert html.index(">ALLOW<") < html.index(">DENY<")
    assert "default-src 'none'" in html
    with pytest.raises(ValueError):
        incident_report(rows + [dict(rows[0], trace_id="other")])


def test_policy_guidance():
    checks = {
        "emergency_read_only": "read-only",
        "tool_manifest_required": "tools/list",
        "tool_argument_constraint": "numeric limits",
        "unexpected_tool_argument": "approved fields",
        "manifest_drift_detected": "input schema",
        "policy_unavailable": "verified policy",
        "tainted_sink_hitl": "untrusted input",
        "sensitive_path_access": "credential stores",
        "explicit_tool_deny": "denied tools",
        "default_deny_unlisted_tool": "permission review",
    }
    for rule_id, hint in checks.items():
        title, advice = rule_guide(rule_id)
        assert title and hint in advice
    # The viewer supplies its own guidance even for imported rule names.
    assert rule_guide("untrusted advice") == rule_guide("")
    assert "untrusted advice" not in " ".join(rule_guide("untrusted advice"))


def test_related_decision_navigation(tmp_path):
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no graphical display")
    root.withdraw()
    try:
        viewer = Viewer(root)
        viewer.load_demo()
        assert root.bind("<F3>") and root.bind("<Shift-F3>")
        assert viewer.next_rule.instate(["disabled"])
        viewer.decision.set("DENY")
        viewer.tree.selection_set("0")
        root.update()
        assert "freeze" in viewer.guide_title.get()
        assert viewer.previous_rule.instate(["disabled"])
        viewer.tree.selection_set("1")
        root.update()
        assert "tools/list" in viewer.guide_text.get()
        assert viewer.rule_count.get().endswith("1 of 2")
        viewer.next_rule.invoke()
        root.update()
        assert viewer.tree.selection() == ("2",)
        assert viewer.rule_count.get().endswith("2 of 2")
        viewer.next_rule.invoke()
        assert viewer.tree.focus() == "1"
        viewer.previous_rule.invoke()
        assert viewer.tree.selection() == ("2",)

        chosen = viewer.filtered[2]
        viewer.order("ts")
        assert viewer.tree.selection() == ("0",)
        assert viewer.filtered[0] is chosen
        viewer.search.set(chosen["event_id"])
        assert viewer.filtered == [chosen]
        assert viewer.rule_count.get().endswith("1 of 1")
        assert viewer.next_rule.instate(["disabled"])
        viewer.search.set("no-match")
        assert not viewer.tree.selection() and not viewer.rule_count.get()
        assert viewer.move_related(1) == "break"
        viewer.search.set("")
        viewer.tree.selection_set("0")
        source = tmp_path / "snapshot.json"
        source.write_text(json.dumps({"events": [dict(chosen, rule_id="")]}))
        assert viewer.load(source)
        assert not viewer.tree.selection() and not viewer.rule_count.get()
        viewer.tree.selection_set("0")
        root.update()
        assert viewer.guide_title.get() == rule_guide("")[0]
        assert viewer.next_rule.instate(["disabled"])
    finally:
        root.destroy()


def test_alert_groups():
    from cli.desktop import alert_report, alert_groups
    from tools.site_model import alert_example, ROOT

    assert (ROOT / "site/alerts.html").read_text(encoding="utf8") == alert_example()
    base = dict(
        tool_name="<img>",
        server_id="docs",
        event_id="1",
        trace_id="a",
        decision="DENY",
        rule_id="duplicate_request",
        args_redacted={"hidden": "private marker"},
    )
    rows = [dict(base, ts=f"2026-01-01T00:{m:02}:00Z") for m in (11, 5, 0)]
    rows.extend([dict(rows[0], server_id="other"), dict(rows[0], decision="ALLOW")])
    assert sorted(map(len, alert_groups(rows))) == [1, 1, 2]
    html = alert_report(rows, limited=True)
    assert "4 alerts in 3 groups" in html and "truncated" in html
    assert (
        "<img>" not in html and "&lt;img&gt;" in html and "private marker" not in html
    )


def test_latency_heatmap(tmp_path):
    from sentinel_core.latency_report import render, aggregate
    from tools.site_model import latency_example, ROOT

    assert (ROOT / "site/latency.html").read_text(encoding="utf8") == latency_example()
    base = dict(
        server_id="<script>name",
        ts="2026-01-01T05:00:00+02:00",
        tool_name="private-marker",
    )
    file = tmp_path / "snapshot.json"
    file.write_text(
        json.dumps(
            {
                "events": [
                    base,
                    dict(base, gateway_latency_ms=0),
                    dict(base, ts="2026-01-01T04:00:00Z", gateway_latency_ms=123),
                ]
            }
        )
    )
    rows, _ = read_events(file)
    assert aggregate(rows)["<script>name"] == [[0], [123], [], [], [], []]
    html = render(rows, limited=True)
    assert "2 measurements" in html and "1 missing" in html and "truncated" in html
    assert (
        "<script>" not in html
        and "&lt;script&gt;" in html
        and "private-marker" not in html
    )
    assert "default-src 'none'" in html


def test_latency_budget(tmp_path, capsys):
    from sentinel_core.latency_report import budget
    from cli.main import main

    assert budget({}, 20, 9900)["met"] is None
    for threshold, target in [(0, 1), (float("inf"), 50), (5, 0), (5, 10001)]:
        with pytest.raises(ValueError):
            budget({}, threshold, target)
    result = budget({"b": [[20] * 99], "a": [[21]]}, 20, 9900)
    assert (
        result["met"]
        and result["remaining"] == 0
        and result["servers"][0]["server"] == "a"
    )
    assert not budget({"a": [[20] * 98 + [21]]}, 20, 9900)["met"]
    db = tmp_path / "db"
    ledger(db)
    args = ["latency-budget", str(db)]
    assert main(args) == 0
    assert main(args + ["--limit-ms", "2"]) == 1
    capsys.readouterr()
    rows, _ = read_events(db)
    del rows[0]["gateway_latency_ms"]
    snap = tmp_path / "sample.json"
    snap.write_text(json.dumps({"events": rows}))
    assert main(["latency-budget", str(snap)]) == 2
    assert json.loads(capsys.readouterr().out)["missing"] == 1


def test_log_forecast(tmp_path, capsys):
    from sentinel_core.latency_report import forecast
    from cli.main import main

    rows = [{"id": 1}, {"id": 22}]
    assert forecast(rows, 1, 1)["projected_bytes"] == 10
    assert forecast(rows, 2, 1)["sample_bytes"] == 19
    assert forecast(rows, 2, 1)["estimated_usd"] == "0.000000"
    assert forecast(rows, 2000000000, 1, "0.5")["estimated_usd"] == "9.500000"
    db = tmp_path / "events.db"
    ledger(db)
    cmd = ["log-forecast", str(db), "--daily-events", "500"]
    assert main(cmd) == 0
    raw = capsys.readouterr().out
    assert "secret" not in raw and "demo" not in raw
    assert json.loads(raw)["sample_events"] == 2
    for flag, value in [
        ("--days", "0"),
        ("--usd-per-gb", "-1"),
        ("--usd-per-gb", "nan"),
    ]:
        assert main(cmd + [flag, value]) == 2


def test_catalog_usage(tmp_path, capsys):
    from cli.main import main
    from sentinel_core.usage import render
    from tools.site_model import ROOT, mix_example

    assert (ROOT / "site/decisions.html").read_text(encoding="utf8") == mix_example()
    assert "&lt;b&gt;" in render([dict(server_id="<b>", decision="unknown")])
    db = tmp_path / "ledger.db"
    ledger(db)
    before = db.read_bytes()
    catalog = tmp_path / "units.json"
    catalog.write_text('{"unused":{"unit":"Ops"}}')
    assert main(["usage", str(db), "--catalog", str(catalog)]) == 0
    raw = capsys.readouterr().out
    assert "secret" not in raw and '"agent"' not in raw
    active, idle = json.loads(raw)
    assert active == dict(server_id="server", calls=2, agents=1, allowed=1,
                          denied=1, review=0, other=0, unit="", mapped=False, micro_usd=0)
    assert idle["mapped"] and idle["calls"] == 0
    assert db.read_bytes() == before


def test_usage_allocation(tmp_path, capsys):
    import csv
    from cli.main import main

    db = tmp_path / "ledger.db"
    ledger(db)
    catalog = tmp_path / "units.json"
    cmd = ["usage", str(db), "--catalog", str(catalog), "--csv"]
    catalog.write_text('{"server":{"unit":" =Sales, US","micro_usd_per_allow":50}}')
    assert main(cmd) == 0
    row, = csv.DictReader(capsys.readouterr().out.splitlines())
    assert row["unit"] == "' =Sales, US" and row["micro_usd"] == "50"
    for bad in ['{"unit":"a","unit":"b"}', '{"unit":"x","micro_usd_per_allow":-1}', '{}']:
        catalog.write_text('{"server":' + bad + '}')
        assert main(cmd) == 2
        assert not capsys.readouterr().out


def test_daily_integrity(tmp_path, monkeypatch, capsys):
    import sqlite3
    from contextlib import closing
    from cli.main import main
    from sentinel_core import audit_monitor
    from cli.desktop import verification_label

    path = tmp_path / "events.db"
    cmd = ["audit-monitor", str(path)]
    assert main(cmd) == 1 and not path.exists()
    assert json.loads(capsys.readouterr().out)["status"] == "unavailable"
    ledger(path)
    before = path.read_bytes()
    assert main(cmd) == 0
    assert json.loads(capsys.readouterr().out)["healthy"]
    assert main(cmd + ["--minimum-free", str(2**62)]) == 1
    assert json.loads(capsys.readouterr().out)["low_space"]
    assert before == path.read_bytes()
    sleeps = []

    def advance(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 1:
            with closing(sqlite3.connect(path)) as db:
                db.execute("delete from security_events where seq=2")
                db.commit()
        elif len(sleeps) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(audit_monitor.time, "sleep", advance)
    assert main(cmd + ["--daily"]) == 130
    reports = list(map(json.loads, capsys.readouterr().out.splitlines()))
    assert sleeps == [86400] * 3
    assert [r["status"] for r in reports] == ["intact", "history_changed", "history_changed"]
    assert "History changed" in verification_label(reports[1])
    assert "secret" not in str(reports)


def test_merkle_checkpoint(tmp_path, capsys):
    import hashlib
    import sqlite3
    from contextlib import closing
    from cli.main import main
    from sentinel_core.audit_monitor import merkle_root

    db = tmp_path / "ledger.db"
    ledger(db)
    saved = tmp_path / "baseline.json"
    cmd = ["audit-monitor", str(db)]
    save = [*cmd, "--save-checkpoint", str(saved)]
    compare = [*cmd, "--checkpoint", str(saved)]
    assert main(save) == 0
    assert json.loads(capsys.readouterr().out)["checkpoint_saved"]
    raw = saved.read_bytes()
    assert b"secret" not in raw and b"agent" not in raw
    assert main(save) == 1 and saved.read_bytes() == raw
    assert main(compare) == 0
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("DELETE FROM security_events WHERE seq=2")
        conn.commit()
        assert main(cmd) == 0
        capsys.readouterr()
        assert main(compare) == 1
        assert json.loads(capsys.readouterr().out)["status"] == "checkpoint_mismatch"
        saved.unlink()
        assert main(save) == 0
        baseline = json.loads(saved.read_bytes())
        saved.write_text(json.dumps(dict(baseline, root="0" * 64)))
        assert main(compare) == 1
        saved.write_text("{}")
        assert main(compare) == 1
        saved.write_text(json.dumps(baseline))
        conn.execute("DELETE FROM security_events")
        conn.commit()
    ledger(db)
    assert main(compare) == 0
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE security_events(seq INTEGER PRIMARY KEY, event_hash TEXT)")
        nodes = []
        for i in range(1, 18):
            digest = bytes([i]) * 32
            conn.execute("INSERT INTO security_events VALUES (?,?)", (i, digest.hex()))
            nodes.append(hashlib.sha256(b"\x00" + digest).digest())
            layer = nodes[:]
            while len(layer) > 1:
                layer = [
                    hashlib.sha256(b"\x01" + layer[k] + layer[k + 1]).digest()
                    for k in range(0, len(layer) - 1, 2)
                ] + ([layer[-1]] if len(layer) % 2 else [])
            assert merkle_root(conn, i) == layer[0].hex()
