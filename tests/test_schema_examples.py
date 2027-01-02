import json
from cli.main import main
from sentinel_core.schema_examples import analyze, sample, validate


def test_examples(tmp_path):
    schema = {
        "type": "object",
        "properties": {
            "count": {"type": "integer", "minimum": 2, "maximum": 8},
            "maybe": {"type": ["null", "string"]},
            "child": {"$ref": "#/$defs/item"},
            "choice": {"oneOf": [{"type": "number"}, {"type": "integer"}]},
        },
        "required": ["count", "maybe"],
        "$defs": {
            "item": {
                "type": "object",
                "properties": {"child": {"$ref": "#/$defs/item"}},
            },
            "unused": {"type": "boolean"},
        },
    }
    snapshot = {"tools": [{"name": "sample", "inputSchema": schema}]}
    data = analyze(snapshot)["samples"]["sample"]
    assert data["cycles"][0][0] == "/$defs/item"
    assert data["unused"] == ["/$defs/unused"]
    assert data["example"] == {"count": 2, "maybe": None}
    assert data["nullable"][1] == {
        "field": "/properties/maybe",
        "omittable": False,
        "accepts_null": True,
    }
    assert data["overlaps"][0]["branches"] == [0, 1]
    assert data["bounds"][1]["value"] == 8
    path, corpus, page, report = [
        tmp_path / k for k in ("schema", "cases", "tree.html", "report")
    ]
    path.write_text(json.dumps(snapshot))
    corpus.write_text(
        json.dumps(
            [{"name": "sample", "arguments": {"count": 2, "maybe": None, "choice": 1}}]
        )
    )
    assert (
        main(
            [
                "schema-review",
                str(path),
                "--html",
                str(page),
                "--corpus",
                str(corpus),
                "--out",
                str(report),
            ]
        )
        == 1
    )
    assert json.loads(report.read_text())["corpus"][0]["errors"][0]["matches"] == 2
    assert "<details>" in page.read_text()


def test_minimal():
    schema = dict(type="array", minItems=2, items=dict(type="string", minLength=3))
    assert sample(schema, {}) == ["xxx", "xxx"]
    assert not validate(["abc", "def"], schema, {})
    assert validate(True, dict(enum=[1]), {})
    assert (
        validate(1, dict(oneOf=[dict(type="boolean"), dict(type="string")]), {})[0][
            "matches"
        ]
        == 0
    )


def test_boundary_values():
    fields = {
        "text": dict(type="string", minLength=1, maxLength=4),
        "list": dict(
            type="array", items=dict(type="boolean"), minItems=2, maxItems=1000000
        ),
        "count": dict(type="integer", minimum=-1.5, maximum=2.9),
    }
    data = analyze({"tools": [dict(name="test", inputSchema=dict(properties=fields))]})
    bounds = data["samples"]["test"]["bounds"]
    assert [r.get("example") for r in bounds] == [
        "x",
        "xxxx",
        [False, False],
        None,
        -1,
        2,
    ]
    assert bounds[3]["skipped"]
