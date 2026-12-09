#!/usr/bin/env python3
"""Integrity checks for the daily vulnerability dataset.

Per day: every panel image is accounted for, finding rows match the raw Trivy
reports exactly, the CVE subset matches what Porygon's backend stored, every CVE
has an intel row, and manifest checksums match the files on disk.
Across days: no rotating image repeats, and every fixed image appears each day.
Exit code 1 if any check fails.
"""
from __future__ import annotations

import argparse
import csv
import sys
from datetime import date as Date
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATASET_ROOT, images_for_day, load_panel, parse_date, read_json, sha256_file  # noqa: E402


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def check_day(out: Path, panel: dict) -> list[str]:
    problems: list[str] = []
    day = parse_date(out.name)
    for name in ("status.json", "images.csv", "findings.csv", "intel.csv", "manifest.json"):
        if not (out / name).is_file():
            return [f"{out.name}: missing {name}"]
    status = read_json(out / "status.json")
    images = read_csv(out / "images.csv")
    findings = read_csv(out / "findings.csv")
    intel = read_csv(out / "intel.csv")
    manifest = read_json(out / "manifest.json")

    expected = {item["tag"] for item in images_for_day(panel, day)}
    present = {row["image_key"] for row in images}
    if expected - present:
        problems.append(f"{out.name}: panel images with no record: {sorted(expected - present)}")

    ok_scans = {row["scan_id"]: row for row in images if row["status"] == "ok"}
    per_scan = Counter(row["scan_id"] for row in findings)
    for scan_id in per_scan:
        if scan_id not in ok_scans:
            problems.append(f"{out.name}: findings reference unknown scan {scan_id}")
    for scan_id, row in ok_scans.items():
        raw = read_json(out / "raw" / f"{scan_id}.trivy.json")
        if raw is None:
            problems.append(f"{out.name}: raw report missing for {row['image_key']}")
            continue
        raw_entries = sum(len(r.get("Vulnerabilities") or []) for r in raw.get("Results") or [])
        if raw_entries != per_scan.get(scan_id, 0):
            problems.append(f"{out.name}: {row['image_key']} has {per_scan.get(scan_id, 0)} rows but raw report has {raw_entries}")
        backend_rows = status["images"][row["image_key"]].get("finding_rows_in_backend")
        cve_rows = sum(1 for f in findings if f["scan_id"] == scan_id and f["id_type"] == "CVE")
        if backend_rows is not None and backend_rows != cve_rows:
            problems.append(f"{out.name}: {row['image_key']} CVE rows {cve_rows} != Porygon backend rows {backend_rows}")

    intel_cves = {row["cve_id"] for row in intel}
    missing = {f["vulnerability_id"] for f in findings if f["id_type"] == "CVE"} - intel_cves
    if missing:
        problems.append(f"{out.name}: {len(missing)} CVEs have no intel row (e.g. {sorted(missing)[:3]})")

    stale = [r["cve_id"] for r in intel
             if r["fetched_at"] and abs((Date.fromisoformat(r["fetched_at"][:10]) - day).days) > 1]
    if stale:
        problems.append(f"{out.name}: {len(stale)} intel rows were fetched on a different day (e.g. {stale[:3]})")

    for rel, digest in manifest["files"].items():
        path = out / rel
        if not path.is_file() or sha256_file(path) != digest:
            problems.append(f"{out.name}: checksum mismatch for {rel}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--date", help="validate only this day (cross-day checks still run on all days)")
    args = parser.parse_args()

    panel = load_panel()
    days = sorted(p for p in DATASET_ROOT.iterdir() if p.is_dir() and p.name[:4].isdigit()) if DATASET_ROOT.is_dir() else []
    if not days:
        raise SystemExit("No collection days found")
    problems: list[str] = []
    for out in days:
        if args.date and out.name != args.date:
            continue
        problems += check_day(out, panel)

    rotating_days: dict[str, list[str]] = defaultdict(list)
    for out in days:
        if not (out / "images.csv").is_file():
            continue
        rows = read_csv(out / "images.csv")
        for row in rows:
            if row["panel"] == "rotating":
                rotating_days[row["image_key"]].append(out.name)
        fixed_expected = {i["tag"] for i in images_for_day(panel, parse_date(out.name)) if i["panel"] == "fixed"}
        fixed_present = {r["image_key"] for r in rows if r["panel"] == "fixed"}
        if fixed_expected - fixed_present:
            problems.append(f"{out.name}: fixed images missing: {sorted(fixed_expected - fixed_present)}")
    for tag, seen in rotating_days.items():
        if len(seen) > 1:
            problems.append(f"rotating image {tag} appears on several days: {seen}")

    if problems:
        print("VALIDATION FAILED")
        for problem in problems:
            print("  -", problem)
        return 1
    print(f"Validation passed for {args.date or f'{len(days)} day(s)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
