import json
import pytest

from cli.main import main
from sentinel_core.export_mask import clean, chunks, EXAMPLE


@pytest.mark.parametrize("style", ["fixed", "category", "alias"])
def test_clean(style):
    data, report = clean(EXAMPLE, dict(style=style, budget=1))
    assert data["contact"] == data["repeat"]
    assert report["legend"]["EMAIL"] == "email"
    if style == "fixed":
        assert data["contact"] == data["headers"]["Cookie"] == "[REDACTED:VALUE]"
    assert data["url"] == "https://example.invalid/docs"
    assert "demo" not in data["file"]
    assert "fictional" not in json.dumps(data)
    assert data["headers"]["Content-Type"] == "application/json"
    assert len(report["samples"]) == 1
    assert report["counts"]["EMAIL"] == 2
    assert report["channels"]["embedded_json"] == 1
    assert report["detector_ns"]["SSN"] >= 0
    assert clean(data, dict(style=style))[0] == data


def test_overlap_and_boundaries():
    key = "-----BEGIN PRIVATE KEY-----\nfoo@example.invalid\n-----END PRIVATE KEY-----"
    data, report = clean({"demo": key, "utf8": "\u00fc"})
    assert data["demo"] == "[REDACTED:PRIVATE_KEY]"
    assert report["overlaps"]["PRIVATE_KEY before EMAIL"] == 1
    raw = json.dumps({"demo": key, "utf8": "\u00fc"}, ensure_ascii=False).encode()
    for i in range(len(raw) + 1):
        assert chunks([raw[:i], raw[i:]]) == data
    with pytest.raises(ValueError):
        chunks([raw], 5)


def test_preflight(tmp_path, capsys):
    source = tmp_path / "input"
    source.write_text(
        json.dumps(
            {
                "a/b": ["secret value"],
                "headers": {"Authorization": "private"},
                "url": "http://user:password@example.invalid/path?key=123#private",
            }
        )
    )
    policy = tmp_path / "policy"
    policy.write_text(
        json.dumps({"fields": {"/a~1b/0": "fixed"}, "headers": ["Authorization"]})
    )
    dest = tmp_path / "safe"
    args = ["mask", str(source), "--policy", str(policy), "--export", str(dest)]
    assert main(args) == 0
    assert "private" not in capsys.readouterr().out
    assert json.loads(dest.read_text()) == {
        "a/b": ["[REDACTED:VALUE]"],
        "headers": {"Authorization": "[REDACTED:KEY_NAME]"},
        "url": "http://example.invalid/path",
    }
    assert main(args) == 2
    capsys.readouterr()
    assert main(["mask", "--demo"]) == 0
    demo = json.loads(capsys.readouterr().out)
    assert demo["original"] == EXAMPLE and demo["preview"] == clean(EXAMPLE)[0]
    assert main(["mask", "--demo", str(source)]) == 2


def test_channel_expectations(tmp_path):
    from cli.main import main
    import json

    cases = [
        dict(channel="headers", sample={"Cookie": "private"}, expected_mask=True),
        dict(channel="file", sample="fiction@example.invalid", expected_mask=False),
        dict(channel="audit", sample="CANARY", expected_mask=True),
    ]
    path = tmp_path / "cases"
    path.write_text(json.dumps(cases))
    output = tmp_path / "report"
    assert main(["mask", str(path), "--review", "--out", str(output)]) == 1
    assert "CANARY" not in output.read_text() and "fiction" not in output.read_text()
    report = json.loads(output.read_text())
    assert report["coverage"]["headers"]["pass"] == 1
    assert report["coverage"]["file"]["overmask"] == 1
    assert report["coverage"]["audit"]["miss"] == 1
