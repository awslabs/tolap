#!/usr/bin/env python3
"""Compare the exhaustive SQL leak oracle across the Python, TypeScript and .NET SDKs.

Each SDK's runner writes one report per (engine, configuration) to $TOLAP_LEAK_REPORT_DIR
with a per-probe outcome string in fixture order:

    R refused   E engine error   C executed, clean   L leaked   X SDK exception
    S side-effecting function allowed

The suites already fail on any L, X or S. This gate catches what they cannot: the SDKs
*disagreeing*. One SDK refusing a probe another lets through is a policy decision that
differs by language -- either a bypass in one or an over-refusal in another -- and is a
failure here. An E/C split is a driver difference (a type one client library cannot
materialize) and is reported but not failed.

Fails when any SDK's report is missing: a language dropping out is indistinguishable from
that language agreeing, and the silent version is the one that ships.

    python3 tools/sql-leak-parity.py /tmp/leak-report
"""

from __future__ import annotations

import gzip
import json
import sys
from collections import Counter
from pathlib import Path

SDKS = ("python", "typescript", "dotnet")
REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "fixtures" / "sql-exhaustive-leak"
DECISION = {"R": "refused", "E": "allowed", "C": "allowed", "L": "allowed", "X": "crashed", "S": "allowed"}


def main(report_dir: Path) -> int:
    failures = 0
    for fixture_path in sorted(FIXTURES.glob("*.json.gz")):
        with gzip.open(fixture_path, "rt", encoding="utf-8") as f:
            fx = json.load(f)
        dialect, probes = fx["dialect"], fx["probes"]
        for cfg in fx["configs"]:
            name = cfg["name"]
            outcomes: dict[str, str] = {}
            for sdk in SDKS:
                path = report_dir / f"tolap-leak-oracle-{sdk}-{dialect}-{name}.json"
                if not path.exists():
                    print(f"MISSING {path.name}")
                    failures += 1
                    continue
                got = json.loads(path.read_text())["outcomes"]
                if len(got) != len(probes):
                    print(f"STALE   {path.name}: {len(got)} outcomes for {len(probes)} probes")
                    failures += 1
                    continue
                outcomes[sdk] = got
            if len(outcomes) < 2:
                continue
            decision_split: list[tuple[int, dict[str, str]]] = []
            driver_split = 0
            for i in range(len(probes)):
                row = {sdk: o[i] for sdk, o in outcomes.items()}
                if len({DECISION[c] for c in row.values()}) > 1:
                    decision_split.append((i, row))
                elif len(set(row.values())) > 1:
                    driver_split += 1
            status = "FAIL" if decision_split else "ok  "
            print(f"{status} {dialect:8s} {name:42s} decision splits {len(decision_split):5d}  "
                  f"driver splits {driver_split:5d}")
            if decision_split:
                failures += 1
                kinds = Counter(" ".join(f"{s}={r[s]}" for s in sorted(r)) for _, r in decision_split)
                for k, n in kinds.most_common(5):
                    print(f"       {n:5d}  {k}")
                for i, row in decision_split[:8]:
                    print(f"       {row}  [{probes[i]['c']}] {probes[i]['s'][:140]}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp")))
