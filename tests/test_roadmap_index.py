from tools.roadmap import inventory


def test_references_are_resolvable():
    result = inventory()
    assert len(result["enterprise"]) == 500
    assert len(result["offline"]) == 600
    for item in result["offline"]:
        if item["case"]:
            assert item["case"]["path"] in item["tests"]
        else:
            assert item["evidence"] == "section only"
    assert result["enterprise"][50]["references"]
    assert result["offline"][54]["case"]["test"] == "test_recover_after_write"
    assert len({r["title"] for r in result["enterprise"]}) == 500
    assert result["enterprise"][240]["title"] == "Clean child environment"
    assert result["enterprise"][475]["title"] == "Independent penetration test"
