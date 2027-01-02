import pytest
from sentinel_core.governance import ApprovalQueue
from sentinel_core.reviewer import board,training
from cli.main import main


def test_claim_and_checklist(tmp_path):
    q=ApprovalQueue(tmp_path/"q.db")
    q.create_request("server","read","agent","Routine",{})
    key=q.create_request("server","transfer","agent","Impact",{"password":"never-output"})
    policy=dict(version="v1",tools={"transfer":dict(priority=4,ttl_seconds=120,checklist=["Check"])})
    start=board(q,policy,one=True)
    assert start["items"][0]["id"]==key and start["pending"]==2
    assert "never-output" not in str(start)
    def act(action,version,actor="amy",**inputs):
        return board(q,policy,dict(id=key,version=version,actor=actor,action=action,**inputs))
    claimed=act("claim",0)
    assert claimed["workload"][0]["count"]==1
    assert not q.decide(key,"APPROVED")
    with pytest.raises(ValueError):
        act("claim",0)
    act("draft",1,decision="DENIED",preset="scope")
    act("undo",2)
    act("clarify",3,note="Provide purpose")
    act("draft",4,decision="APPROVED",note="OK")
    with pytest.raises(ValueError):
        act("submit",5,checked=["Check"])
    act("resume",5)
    act("handoff",6,note="changing shift",to="sam")
    with pytest.raises(ValueError):
        act("undo",7)
    act("draft",7,"sam",decision="APPROVED",note="OK")
    with pytest.raises(ValueError,match="checklist"):
        act("submit",8,"sam")
    policy["version"]="v2"
    assert board(q,policy)["items"][0]["stale"]
    with pytest.raises(ValueError,match="policy"):
        act("submit",8,"sam",checked=["Check"])
    act("refresh",8,"sam")
    act("draft",9,"sam",decision="APPROVED",note="Rechecked")
    result=act("submit",10,"sam",checked=["Check"])
    assert result["receipts"][0]["status"]=="APPROVED"
    assert result["receipts"][0]["review_seconds"]>=0
    assert q.list_requests("APPROVED")[0]["decided_by"]=="sam"


def test_training(tmp_path):
    db=tmp_path/"fiction.db"
    data=training(db)
    assert main(["reviews",str(db),"--training"])==2
    assert data["items"][2]["changed_fields"]==["amount"]
    first,second=data["duplicates"][0]
    q=ApprovalQueue(db)
    assert q.decide(first,"DENIED") and q.decide(second,"APPROVED")
    assert board(q)["inconsistent"]==[[first,second]]
    key=data["items"][2]["id"]
    policy={"tools":{"transfer":{"ttl_seconds":0}}}
    def step(action,v,**kw):
        return board(q,policy,dict(action=action,id=key,actor="a",version=v,**kw))
    step("claim",0)
    step("pause",1,until="2099-01-01T00:00:00Z")
    assert board(q,policy,now="2099-01-02T00:00:00Z")["abandoned"]==[key]
    with pytest.raises(ValueError,match="reason"):
        step("resume",2)
    step("resume",2,note="reviewer available")
    step("draft",3,decision="APPROVED",note="ok")
    with pytest.raises(ValueError,match="expired"):
        step("submit",4)
