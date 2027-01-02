import json
import pytest

from cli.main import main
from sentinel_core.lineage import example, inspect


def test_lineage(tmp_path):
    path = tmp_path/"example"
    assert main(["lineage","--example","--out",str(path)])==0
    obj = json.loads(path.read_text())
    obj["events"][0]["value"] = "private-canary"
    path.write_text(json.dumps(obj))
    report, proof = tmp_path/"report",tmp_path/"proof"
    assert main(["lineage",str(path),"--out",str(report),"--evidence",str(proof)])==0
    result = json.loads(report.read_text())
    assert "private-canary" not in report.read_text()
    assert "private" not in proof.read_text()
    assert result["events"][2]["origins"]=={"private":["one"],"internal":["two"]}
    assert result["events"][2]["bookmarked"]
    assert result["events"][0]["fan_out"]==1
    assert result["events"][3]["origins"]=={"internal":["two"]}
    assert result["observed_ms"]=={"internal":7,"private":8}
    assert len(result["transfers"])==2
    assert result["matrix"]
    assert main(["lineage",str(path),"--focus","three","--depth","0"])==2
    obj["events"][3]["expect"]=[]
    path.write_text(json.dumps(obj))
    assert main(["lineage",str(path),"--previous",str(report)])==1
    obj["events"][3]["release"]["private"]=" "
    with pytest.raises(ValueError):
        inspect(obj)


def test_loops():
    obj = example()
    before = inspect(obj)
    obj["events"][0]["parents"] = ["three","lost"]
    obj["events"][1]["labels"].append("local")
    result = inspect(obj,previous=before)
    assert result["missing"]==[["lost","one"]]
    assert result["loops"]==[["one","three"]]
    assert result["unknown"]==["local"]
    assert result["added"]==[("three","one")]
    assert result["events"][0]["origins"]["internal"]==["two"]
    assert [e["id"] for e in inspect(obj,label="private")["events"]]==["one","three"]
    assert inspect(obj,focus="four",depth=1)["truncated"]
