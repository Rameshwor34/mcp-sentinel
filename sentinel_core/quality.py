"""Local reproducibility reports and small, synthetic release rehearsals."""

from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import platform
import random
import sqlite3
import sys
import tempfile
import time
import tracemalloc

from . import contracts, planner, export_mask, lineage
from .eval_harness import run_evaluation_suite, compare_runs, load_suite
from .models import utc_now_iso
from .ratelimit import TokenBucketLimiter
from .server import DEFAULT_SUITE, OPENAPI_SPEC


@dataclass
class Clock:
    seconds: float = 0.0

    def advance(self, amount):
        if amount < 0:
            raise ValueError("negative interval")
        self.seconds += amount
        return self.seconds


def shrink(items, fails):
    """Reduce a synthetic failing sequence by deleting unnecessary chunks."""
    result = list(items)
    if not fails(result):
        raise ValueError("input did not reproduce the failure")
    size = max(1, len(result) // 2)
    while size:
        cursor = 0
        while cursor < len(result):
            test = result[:cursor] + result[cursor + size :]
            if fails(test):
                result = test
            else:
                cursor += size
        size //= 2
    return result


def generated(seed, count):
    rng = random.Random(seed)
    return sorted(
        [
            dict(id=f"sample-{i:06}", ms=rng.randrange(100), cost=rng.choice([1, 1, 2]))
            for i in range(count)
        ],
        key=lambda row: (row["ms"], row["id"]),
    )


def exercise(rows):
    clock = Clock()
    quota = TokenBucketLimiter(10, 5)
    decisions = []
    for row in rows:
        now = clock.advance(row["ms"] / 1000 - clock.seconds)
        decisions.append(quota.allow("demo", cost=row["cost"], now=now)[0])
    return decisions


def normalize(cases):
    seen = defaultdict(list)
    coverage = defaultdict(Counter)
    for case in cases:
        normalized = {
            k: v
            for k, v in case.items()
            if k not in ("id", "category", "provenance", "notes")
        }
        seen[json.dumps(normalized, sort_keys=True, separators=(",", ":"))].append(
            case["id"]
        )
        coverage[case.get("category", case["kind"])][
            "block" if case["expected_block"] else "allow"
        ] += 1
    return dict(
        duplicates=[group for group in seen.values() if len(group) > 1],
        coverage={
            name: dict(
                allow=values["allow"],
                block=values["block"],
                missing=[k for k in ("allow", "block") if not values[k]],
            )
            for name, values in sorted(coverage.items())
        },
    )


def rehearsal(seed=42, repeats=2, registry=None, previous=None, ratio=1.5):
    if repeats < 1 or ratio <= 0:
        raise ValueError("invalid benchmark settings")
    identity = hashlib.sha256(
        (platform.node() + platform.machine() + sys.version).encode()
    ).hexdigest()[:20]
    rows = generated(seed, 64)
    provenance = dict(
        seed=seed,
        created=utc_now_iso(),
        fixture="seeded token consumption v1",
        count=len(rows),
        suite=DEFAULT_SUITE.name,
        suite_digest=hashlib.sha256(DEFAULT_SUITE.read_bytes()).hexdigest(),
    )
    if registry:
        with closing(sqlite3.connect(registry)) as db, db:
            db.execute(
                "create table if not exists run_seeds(id integer primary key,record text)"
            )
            db.execute(
                "insert into run_seeds(record) values(?)", (json.dumps(provenance),)
            )
    started = time.perf_counter_ns()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        with tempfile.TemporaryDirectory() as root:
            trial = Path(root) / "trial"
            trial.mkdir()
            results = [
                run_evaluation_suite(DEFAULT_SUITE, profile=True, scratch=trial)
                for _ in range(repeats)
            ]
            runs = compare_runs(results) if repeats > 1 else None
            demo = exercise(rows)
            # Retain the smallest reproducible local quota refusal, without user data.
            minimal = (
                shrink(rows, lambda part: False in exercise(part))
                if False in demo
                else []
            )
            data = contracts.inspect(
                json.loads(OPENAPI_SPEC.read_text(encoding="utf8"))
            )
            check = planner.solve(planner.example())
            checks = dict(
                evaluation=all(r["metrics"]["f1"] >= 0.85 for r in results),
                consistent=not runs or not runs["inconsistent"],
                api=not any(
                    data[k]
                    for k in (
                        "unimplemented",
                        "undocumented",
                        "duplicates",
                        "unresolved",
                    )
                ),
                graph=not check["partial"]
                and all(
                    all(point["acceptance"].values())
                    for plan in check["plans"].values()
                    for point in plan["curve"]
                ),
                lineage=not lineage.inspect(lineage.example())["failures"],
                mask=export_mask.clean(export_mask.EXAMPLE)[0] != export_mask.EXAMPLE,
                deterministic=demo == exercise(generated(seed, len(rows))),
            )
            testfile = trial / "sample.json"
            testfile.write_text(json.dumps(rows), encoding="utf8")
            checks["serialized"] = (
                json.loads(testfile.read_text(encoding="utf8")) == rows
            )
            testfile.unlink()
            checks["empty_before_cleanup"] = not any(trial.iterdir())
        checks["temporary_directory_removed"] = not Path(root).exists()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if not tracing:
            tracemalloc.stop()
    duration = time.perf_counter_ns() - started
    measures = dict(
        peak_bytes=peak, elapsed_ns=duration, repeats=repeats, machine=identity
    )
    if previous:
        before = previous["measurements"]
        if (
            before["machine"] != identity
            or before["repeats"] != repeats
            or previous["provenance"]["suite_digest"] != provenance["suite_digest"]
        ):
            raise ValueError("incompatible baseline")
        for key in ("peak_bytes", "elapsed_ns"):
            checks[key] = measures[key] <= before[key] * ratio
    return dict(
        provenance=provenance,
        checks=checks,
        passed=all(checks.values()),
        measurements=measures,
        fixtures=normalize(load_suite(DEFAULT_SUITE)),
        metrics=results[0]["metrics"],
        comparison=runs,
        smallest_refusal=minimal,
    )


def heatmap(report):
    from html import escape

    coverage = report["fixtures"]["coverage"]
    rows = []
    for category, counts in coverage.items():
        cells = []
        for outcome in ("allow", "block"):
            n = counts[outcome]
            level = "many" if n > 4 else "some" if n else "missing"
            cells.append(f'<td class="{level}">{n or "Untested"}</td>')
        rows.append(f'<tr><th scope="row">{escape(category)}</th>{"".join(cells)}</tr>')
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>Evaluation coverage</title>'
        "<style>body{font:16px/1.5 system-ui;color:#143343;max-width:45rem;margin:3rem auto}table{width:100%}td,th{padding:.6rem;text-align:center}th{text-align:left}.missing{background:#ffdfbc}.some{background:#c6ede5}.many{background:#006451;color:white}</style>"
        "<h1>Evaluation coverage</h1><p>Counts by expected decision. Dark green marks five or more cases. Orange marks gaps.</p>"
        "<table><thead><tr><th>Category</th><th>Allow</th><th>Block</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></html>"
    )
