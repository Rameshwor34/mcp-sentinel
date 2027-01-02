from hashlib import sha256
import pytest
from tools.verify_release import compare


def test_reproducible_wheels(tmp_path):
    a = tmp_path / "A.whl"
    folder = tmp_path / "second"
    folder.mkdir()
    b = folder / a.name
    a.write_bytes(b"same")
    b.write_bytes(b"same")
    assert compare(a, b) == sha256(b"same").hexdigest()
    b.write_bytes(b"different")
    with pytest.raises(ValueError):
        compare(a, b)
    other = tmp_path / "B.whl"
    other.write_bytes(a.read_bytes())
    with pytest.raises(ValueError):
        compare(a, other)
