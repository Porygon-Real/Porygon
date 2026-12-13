#!/usr/bin/env python3
"""Snapshot the batches collected so far, before a new batch is added.

The snapshot is what verify_batches_unchanged.py later compares against, so it
must be taken BEFORE the new batch's first run writes anything. windows.csv and
images.csv are filtered to the kept batches (as the batch1-2 snapshot was);
process_events and rule_matches are already one file per batch, so each kept
batch's process_events-<batch>.csv and rule_matches-<batch>.csv is copied whole;
summary.json, manifest.json,
readme.md and substitutions.csv are copied whole, and SHA256SUMS records a
checksum of every file written.

    python3 scripts/runtime/snapshot_batches.py --kept batch1 batch2 batch3

Writes datasets/runtime/archive/batch<first>-<last>-<date>/ and refuses to
overwrite a snapshot that already exists, so it can never silently replace the
record an earlier batch was verified against.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt_common import RUNTIME_ROOT, utc_now  # noqa: E402

TABLES = ("windows.csv", "images.csv")
SPLIT_PREFIXES = ("process_events", "rule_matches")  # one file per batch, copied whole
WHOLE = ("summary.json", "manifest.json", "readme.md", "substitutions.csv")

csv.field_size_limit(10**9)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kept", nargs="+", default=["batch1", "batch2", "batch3"],
                        help="the batches to snapshot (default: batch1 batch2 batch3)")
    parser.add_argument("--date", default=utc_now()[:10], help="date in the folder name (default: today, UTC)")
    parser.add_argument("--out", help="override the output folder")
    args = parser.parse_args()

    kept = sorted(set(args.kept))
    numbers = "-".join(b.replace("batch", "") for b in kept)
    out = Path(args.out) if args.out else RUNTIME_ROOT / "archive" / f"batch{numbers}-{args.date}"
    if out.exists():
        print(f"FAIL {out} already exists; a snapshot is never overwritten")
        return 1
    out.mkdir(parents=True)

    written: list[Path] = []
    for name in TABLES:
        source = RUNTIME_ROOT / name
        with source.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.reader(handle))
        header, index = rows[0], rows[0].index("batch")
        rows = [header] + [r for r in rows[1:] if r[index] in kept]
        target = out / name
        with target.open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerows(rows)
        written.append(target)
        print(f"{name}: {len(rows) - 1} rows for {', '.join(kept)}")
    # process_events and rule_matches are one file per batch (a single file passed
    # 90 MB / neared 100 MB and GitHub refuses a file over 100 MB), so a kept batch's
    # file needs no filtering: it already holds exactly that batch's rows, in order.
    for prefix in SPLIT_PREFIXES:
        for batch in kept:
            source = RUNTIME_ROOT / f"{prefix}-{batch}.csv"
            if not source.is_file():
                print(f"FAIL {source.name} is missing; cannot snapshot {batch}'s {prefix}")
                return 1
            shutil.copy2(source, out / source.name)
            written.append(out / source.name)
            with source.open(newline="", encoding="utf-8") as handle:
                count = sum(1 for _ in csv.reader(handle)) - 1
            print(f"{source.name}: copied whole, {count} rows")
    for name in WHOLE:
        source = RUNTIME_ROOT / name
        if not source.is_file():
            print(f"note {name} is absent, nothing copied")
            continue
        shutil.copy2(source, out / name)
        written.append(out / name)
        print(f"{name}: copied whole")

    sums = out / "SHA256SUMS"
    sums.write_text("".join(f"{sha256_file(p)}  {p.name}\n" for p in sorted(written)), encoding="utf-8")
    print(f"wrote {sums} over {len(written)} files")
    print(f"snapshot ready: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
