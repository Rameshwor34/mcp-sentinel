import json
import pytest

from cli.desktop import Viewer, read_events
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
    finally:
        root.destroy()
