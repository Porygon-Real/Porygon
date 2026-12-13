#!/usr/bin/env python3
"""Check that adding a batch left the earlier batches untouched.

Defaults to batch 3's check (batches 1 and 2 against the batch1-2 snapshot);
--kept and --snapshot move it to a later batch.

Compares the current dataset with the snapshot taken before batch 3 started
(datasets/runtime/archive/batch1-2-<date>/), whose tables already carry the
batch column:

  - the batch1 and batch2 rows of windows.csv and images.csv are identical, in
    order, to the snapshot;
  - each kept batch's process_events-<batch>.csv and rule_matches-<batch>.csv is
    identical, in order, to the snapshot's rows for that batch (a snapshot taken
    before a table was split per batch holds it in one process_events.csv /
    rule_matches.csv, read here filtered to the batch, giving the same rows in
    the same order);
  - per_batch.batch1, per_batch.batch2 and every batch 1/2 per_image figure in
    summary.json equal the snapshot's;
  - every raw/ file listed in the snapshot's manifest still has its checksum.

Exit code 1 lists every difference. Nothing here writes to the dataset.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt_common import RUNTIME_ROOT, read_json, sha256_file  # noqa: E402

TABLES = ("windows.csv", "images.csv")
# Tables split one file per batch (process_events, rule_matches): current file name
# per batch, and the single-file name a pre-split snapshot holds them under.
SPLIT_TABLES = (("process_events", "process_events.csv"), ("rule_matches", "rule_matches.csv"))
KEPT = {"batch1", "batch2"}  # default; --kept overrides it
csv.field_size_limit(10**9)


def rows_of(path: Path) -> list[list[str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.reader(handle))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--snapshot", default=str(RUNTIME_ROOT / "archive" / "batch1-2-2026-11-21"))
    parser.add_argument("--kept", nargs="*", default=sorted(KEPT),
                        help="the batches that must be identical to the snapshot "
                             "(default: batch1 batch2, as for batch 3)")
    args = parser.parse_args()
    kept = set(args.kept)
    label = "/".join(b.replace("batch", "") for b in sorted(kept))
    snap = Path(args.snapshot)
    problems: list[str] = []
    if not snap.is_dir():
        print(f"FAIL snapshot {snap} is missing")
        return 1
    for name in TABLES:
        current, snapshot = rows_of(RUNTIME_ROOT / name), rows_of(snap / name)
        if current[0] != snapshot[0]:
            problems.append(f"{name}: header changed")
            continue
        index = current[0].index("batch")
        kept_now = [r for r in current[1:] if r[index] in kept]
        if kept_now == snapshot[1:]:
            print(f"OK   {name}: {len(kept_now)} batch {label} rows identical to the snapshot")
        else:
            problems.append(f"{name}: {len(kept_now)} batch {label} rows vs "
                            f"{len(snapshot) - 1} in the snapshot")
    for prefix, legacy_name in SPLIT_TABLES:
        for batch in sorted(kept):
            current_path = RUNTIME_ROOT / f"{prefix}-{batch}.csv"
            if not current_path.is_file():
                problems.append(f"{prefix}-{batch}.csv is missing")
                continue
            current = rows_of(current_path)
            snap_split = snap / f"{prefix}-{batch}.csv"
            if snap_split.is_file():
                snapshot = rows_of(snap_split)
                expected = snapshot[1:]
            else:
                # A snapshot from before this table was split per batch: one
                # {prefix}.csv, which this filters to the batch. Filtering keeps the
                # original relative order, and export.py writes each batch's file in
                # that same order, so the two lists match row for row when nothing
                # has changed.
                legacy = snap / legacy_name
                if not legacy.is_file():
                    problems.append(f"snapshot has no {prefix} rows for {batch}")
                    continue
                snapshot = rows_of(legacy)
                index = snapshot[0].index("batch")
                expected = [r for r in snapshot[1:] if r[index] == batch]
            if current[0] != snapshot[0]:
                problems.append(f"{prefix}-{batch}.csv: header changed")
            elif current[1:] == expected:
                print(f"OK   {prefix}-{batch}.csv: {len(expected)} rows identical to the snapshot")
            else:
                problems.append(f"{prefix}-{batch}.csv: {len(current) - 1} rows vs "
                                f"{len(expected)} in the snapshot")
    now, then = read_json(RUNTIME_ROOT / "summary.json", {}) or {}, read_json(snap / "summary.json", {}) or {}
    for batch in sorted(kept):
        if (now.get("per_batch") or {}).get(batch) != (then.get("per_batch") or {}).get(batch):
            problems.append(f"summary.json per_batch.{batch} changed")
    for image, figures in (then.get("per_image") or {}).items():
        if (now.get("per_image") or {}).get(image) != figures:
            problems.append(f"summary.json per_image.{image} changed")
    if not any(p.startswith("summary.json") for p in problems):
        print(f"OK   summary.json: batch {label} figures equal the snapshot")
    checked = 0
    for name, digest in ((read_json(snap / "manifest.json", {}) or {}).get("files") or {}).items():
        if name.startswith("raw/"):
            path = RUNTIME_ROOT / name
            if not path.is_file():
                problems.append(f"raw file missing: {name}")
            elif sha256_file(path) != digest:
                problems.append(f"raw file changed: {name}")
            else:
                checked += 1
    print(f"OK   raw/: {checked} batch {label} files match the snapshot's checksums")
    for problem in problems:
        print("FAIL", problem)
    print(f"batches {label} unchanged" if not problems else f"{len(problems)} problem(s)")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
