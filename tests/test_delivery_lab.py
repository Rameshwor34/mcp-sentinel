import json
import socket

from cli.main import main
from sentinel_core.delivery_lab import fixture, exercise


def test_loopback(monkeypatch):
    original = socket.socket.connect
    attempted = []

    def guard(sock, address):
        attempted.append(address[0])
        assert address[0] == "127.0.0.1"
        return original(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guard)
    spec = fixture()
    spec["delay_ms"] = 5
    result = exercise(spec, send=True)
    assert attempted == ["127.0.0.1"] * 4
    assert result["listener_closed"] and not result["dead_letters"]
    assert result["duplicate_attempts"] == {"a": 1, "b": 1}
    assert result["batches"] == [["a"], ["b"]]
    for key in ("a", "b"):
        assert [r["attempt"] for r in result["received"] if r["id"] == key] == [1, 2]
    assert not any(r["header_differences"] for r in result["received"])
    assert result["starts_ms"] == [0, 10, 25]
    spec["mapping"]["status"] = "decision"
    assert exercise(spec, previous=result)["contract_changes"] == ["a", "b"]
    spec["required"].append("missing")
    assert exercise(spec)["missing"]["a"] == ["missing"]


def test_outbox(tmp_path):
    path, queue, report = [tmp_path / k for k in ("spec", "queue", "report")]
    spec = fixture()
    spec.update(expected_order=["b"], responses={"a": [500] * 3}, workers=1)
    path.write_text(json.dumps(spec))
    assert (
        main(
            [
                "deliveries",
                str(path),
                "--loopback",
                "--queue",
                str(queue),
                "--out",
                str(report),
            ]
        )
        == 1
    )
    result = json.loads(report.read_text())
    assert result["order_matches"] and result["dead_letters"] == {"500": ["a"]}
    assert [r["id"] for r in json.loads(queue.read_text())["events"]] == ["a"]
    assert main(["deliveries", str(queue), "--select", "a"]) == 0
