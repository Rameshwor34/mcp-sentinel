import pytest
from sentinel_core.governance import ApprovalQueue
from sentinel_core.reviewer import board, training
from cli.main import main


def test_claim_and_checklist(tmp_path):
    q = ApprovalQueue(tmp_path / "q.db")
    q.create_request("server", "read", "agent", "Routine", {})
    key = q.create_request(
        "server", "transfer", "agent", "Impact", {"password": "never-output"}
    )
    policy = dict(
        version="v1",
        tools={"transfer": dict(priority=4, ttl_seconds=120, checklist=["Check"])},
    )
    start = board(q, policy, one=True)
    assert start["items"][0]["id"] == key and start["pending"] == 2
    assert len(start["items"]) == 1
    card = start["items"][0]
    assert 0 < card["remaining_seconds"] <= 120
    assert (card["agent"], card["server"], card["tool"], card["reason"]) == (
        "agent",
        "server",
        "transfer",
        "Impact",
    )
    assert "never-output" not in str(start)

    def act(action, version, actor="amy", **inputs):
        return board(
            q,
            policy,
            dict(id=key, version=version, actor=actor, action=action, **inputs),
        )

    claimed = act("claim", 0)
    assert claimed["workload"][0]["count"] == 1
    assert not q.decide(key, "APPROVED")
    with pytest.raises(ValueError):
        act("claim", 0)
    assert (
        act("draft", 1, decision="DENIED", preset="scope")["items"][0]["draft"][
            "reason"
        ]
        == "Outside requested scope"
    )
    assert act("undo", 2)["items"][0]["draft"] is None
    act("clarify", 3, note="Provide purpose")
    act("draft", 4, decision="APPROVED", note="OK")
    with pytest.raises(ValueError):
        act("submit", 5, checked=["Check"])
    act("resume", 5)
    item = act("handoff", 6, note="changing shift", to="sam")["items"][0]
    assert item["owner"] == "sam" and item["history"][-1]["note"] == "changing shift"
    with pytest.raises(ValueError):
        act("undo", 7)
    act("draft", 7, "sam", decision="APPROVED", note="OK")
    with pytest.raises(ValueError, match="checklist"):
        act("submit", 8, "sam")
    policy["version"] = "v2"
    assert board(q, policy)["items"][0]["stale"]
    with pytest.raises(ValueError, match="policy"):
        act("submit", 8, "sam", checked=["Check"])
    act("refresh", 8, "sam")
    act("draft", 9, "sam", decision="APPROVED", note="Rechecked")
    result = act("submit", 10, "sam", checked=["Check"])
    assert result["receipts"][0]["status"] == "APPROVED"
    assert result["receipts"][0]["review_seconds"] >= 0
    assert "never-output" not in str(result["receipts"])
    assert result["receipts"][0]["wait_seconds"] >= 0
    assert q.list_requests("APPROVED")[0]["decided_by"] == "sam"


def test_training(tmp_path):
    db = tmp_path / "fiction.db"
    data = training(db)
    assert main(["reviews", str(db), "--training"]) == 2
    assert data["items"][2]["changed_fields"] == ["amount"]
    first, second = data["duplicates"][0]
    q = ApprovalQueue(db)
    assert q.decide(first, "DENIED") and q.decide(second, "APPROVED")
    assert board(q)["inconsistent"] == [[first, second]]
    key = data["items"][2]["id"]
    policy = {"tools": {"transfer": {"ttl_seconds": 0}}}

    def step(action, v, **kw):
        return board(q, policy, dict(action=action, id=key, actor="a", version=v, **kw))

    step("claim", 0)
    step("pause", 1, until="2099-01-01T00:00:00Z")
    assert board(q, policy, now="2099-01-02T00:00:00Z")["abandoned"] == [key]
    with pytest.raises(ValueError, match="reason"):
        step("resume", 2)
    step("resume", 2, note="reviewer available")
    step("draft", 3, decision="APPROVED", note="ok")
    with pytest.raises(ValueError, match="expired"):
        step("submit", 4)


def test_active_review_time(tmp_path):
    q = ApprovalQueue(tmp_path / "reviews")
    ident = q.create_request("demo", "tool", "a", "test", {})

    def step(action, v, minute, **kw):
        return board(
            q,
            {},
            dict(id=ident, action=action, actor="reviewer", version=v, **kw),
            now=f"2099-01-01T00:{minute:02}:00Z",
        )

    step("claim", 0, 0)
    paused = step("pause", 1, 1, until="2099-01-01T00:04:00Z")
    assert paused["items"][0]["phase"] == "paused"
    step("resume", 2, 4)
    step("clarify", 3, 5, note="need details")
    step("resume", 4, 6)
    step("draft", 5, 7, decision="DENIED", note="missing context")
    receipt = step("submit", 6, 8)["receipts"][0]
    assert receipt["review_seconds"] == 480
    assert receipt["active_seconds"] == receipt["paused_seconds"] == 240
