"""Compare two offline wheel builds of the committed tree, then check the install."""

import argparse
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def compare(first, second):
    if first.name != second.name or first.read_bytes() != second.read_bytes():
        raise ValueError("Wheel builds differ")
    return sha256(first.read_bytes()).hexdigest()


def build(folder, archive, env):
    source = folder / "src"
    with ZipFile(archive) as files:
        files.extractall(source)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-index",
            "--no-deps",
            "--no-build-isolation",
            "--no-cache-dir",
            "-q",
            "-w",
            str(folder),
            ".",
        ],
        cwd=source,
        env=env,
        check=True,
    )
    (wheel,) = folder.glob("*.whl")
    return wheel


def check_install(folder, wheel, env):
    folder.mkdir()
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            "--target",
            str(folder),
            str(wheel),
        ],
        cwd=folder,
        env=env,
        check=True,
    )
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            """
import sys,os
from importlib.metadata import distribution
sys.path.insert(0,os.getcwd())
from cli.desktop import incident_report
from cli.main import main
from sentinel_core.server import WEB_INDEX
from sentinel_core.trends import fixture
from sentinel_core.learning import check_docs
assert not check_docs(verify=True)["broken"]
assert "Fictional demonstration" in incident_report(fixture()["rows"][:1],demo=True)
for name in ("index.html","workspace.js","workspace.css","labels.json","dashboard.js"):
    assert WEB_INDEX.with_name(name).is_file(), name
entries={entry.name:entry.value for entry in distribution("mcp-sentinel").entry_points}
assert entries["sentinel-desktop"]=="cli.desktop:main"
assert entries["sentinel"]=="cli.main:main"
assert main(["eval","--fail-under-f1","0.85","--fail-over-asr","0"])==0
""",
        ],
        cwd=folder,
        env=env,
        check=True,
    )


def verify(output=None):
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    epoch = subprocess.check_output(
        ["git", "show", "-s", "--format=%ct", commit], cwd=ROOT, text=True
    ).strip()
    env = dict(
        os.environ,
        SOURCE_DATE_EPOCH=epoch,
        PIP_DISABLE_PIP_VERSION_CHECK="1",
        PIP_NO_INDEX="1",
    )
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        archive = root / "source.zip"
        subprocess.run(
            ["git", "archive", "--format=zip", "-o", str(archive), commit],
            cwd=ROOT,
            check=True,
        )
        a, b = [build(root / name, archive, env) for name in ("first", "second")]
        digest = compare(a, b)
        check_install(root / "installed", a, env)
        if output:
            output.mkdir(exist_ok=True, parents=True)
            with (output / a.name).open("xb") as dest:
                dest.write(a.read_bytes())
        return dict(
            commit=commit,
            wheel=a.name,
            sha256=digest,
            python=sys.version.split()[0],
            tools={
                name: version(name)
                for name in ("pip", "setuptools", "wheel", "packaging")
            },
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        help="Write a new verified wheel here without overwriting",
    )
    print(json.dumps(verify(parser.parse_args().output), indent=2))
