#!/usr/bin/env python3
"""Combine all collection days into datasets/vuln-daily/combined/.

Outputs:
  images.csv, findings.csv, intel.csv   all days concatenated (each row keeps its date)
  changes.csv                           day-over-day changes for each fixed-panel image
  summary.json                          counts used in the datasheet

changes.csv counts only meaningful changes between consecutive collection days.
A vulnerability entry is identified by (vulnerability_id, package_name, target).
  digest_changed        the tag now points to a different image digest
  entries_added/removed entries present on one day but not the other
  fix_became_available  fixed_version empty before, non-empty now
  status_changed        Trivy status changed (e.g. affected -> fixed)
  severity_changed      severity label changed
  epss_moved            |EPSS(today) - EPSS(previous)| > 0.01 for a CVE in the image both days
  kev_added             CVE in the image newly on the CISA KEV list
"""
from __future__ import annotations

import csv
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATASET_ROOT, utc_now, write_json  # noqa: E402

EPSS_THRESHOLD = 0.01


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_rows(path: Path, rows: list[dict]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields: list[str] = []
    for row in rows:  # union of columns: later days may carry columns earlier days lack
        fields += [key for key in row if key not in fields]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, restval="")
        writer.writeheader()
        writer.writerows(rows)


IMAGE_ID_PREFIX = re.compile(r"^sha256:[0-9a-f]{64}\s*")


def entry_key(row: dict) -> tuple[str, str, str]:
    # Trivy names OS-package targets after the scanned image ID, e.g.
    # "sha256:<id> (debian 13.7)". A rebuilt image gets a new ID, so the ID is
    # dropped here to match the same finding across days. findings.csv keeps the
    # target exactly as Trivy reported it.
    return row["vulnerability_id"], row["package_name"], IMAGE_ID_PREFIX.sub("", row["target"])


def main() -> int:
    days = sorted(p for p in DATASET_ROOT.iterdir() if p.is_dir() and (p / "manifest.json").is_file())
    if not days:
        raise SystemExit("No exported days found")
    combined = DATASET_ROOT / "combined"
    combined.mkdir(parents=True, exist_ok=True)

    tables = {name: [] for name in ("images", "findings", "intel")}
    for out in days:
        for name in tables:
            tables[name].extend(read_csv(out / f"{name}.csv"))
    for name, rows in tables.items():
        write_rows(combined / f"{name}.csv", rows)

    intel = {(r["date"], r["cve_id"]): r for r in tables["intel"]}
    by_image_day: dict[tuple[str, str], dict] = {}
    for row in tables["findings"]:
        by_image_day.setdefault((row["image_key"], row["date"]), {})[entry_key(row)] = row
    images = {(r["image_key"], r["date"]): r for r in tables["images"]}

    changes = []
    fixed_tags = sorted({r["image_key"] for r in tables["images"] if r["panel"] == "fixed"})
    dates = [d.name for d in days]
    for tag in fixed_tags:
        for prev, cur in zip(dates, dates[1:]):
            a, b = images.get((tag, prev)), images.get((tag, cur))
            if not a or not b or a["status"] != "ok" or b["status"] != "ok":
                changes.append({"image_key": tag, "previous_date": prev, "date": cur, "comparable": False,
                                "note": "scan missing or failed on one of the days"})
                continue
            ea, eb = by_image_day.get((tag, prev), {}), by_image_day.get((tag, cur), {})
            both = ea.keys() & eb.keys()
            cves_both = {k[0] for k in both if k[0].startswith("CVE-")}

            def epss(day: str, cve: str) -> float | None:
                value = (intel.get((day, cve)) or {}).get("epss_score")
                return float(value) if value not in (None, "") else None

            epss_moved = sum(
                1 for cve in cves_both
                if epss(prev, cve) is not None and epss(cur, cve) is not None
                and abs(epss(cur, cve) - epss(prev, cve)) > EPSS_THRESHOLD
            )
            kev_added = sum(
                1 for cve in {k[0] for k in eb if k[0].startswith("CVE-")}
                if (intel.get((cur, cve)) or {}).get("kev") == "True"
                and (intel.get((prev, cve)) or {}).get("kev") != "True"
            )
            changes.append({
                "image_key": tag, "previous_date": prev, "date": cur, "comparable": True, "note": "",
                "digest_changed": a["image_digest"] != b["image_digest"],
                "previous_digest": a["image_digest"], "digest": b["image_digest"],
                "entries_previous": len(ea), "entries": len(eb),
                "entries_added": len(eb.keys() - ea.keys()),
                "entries_removed": len(ea.keys() - eb.keys()),
                "fix_became_available": sum(1 for k in both if not ea[k]["fixed_version"] and eb[k]["fixed_version"]),
                "status_changed": sum(1 for k in both if ea[k]["status"] != eb[k]["status"]),
                "severity_changed": sum(1 for k in both if ea[k]["severity"] != eb[k]["severity"]),
                "epss_moved": epss_moved,
                "kev_added": kev_added,
            })
    columns = ["image_key", "previous_date", "date", "comparable", "note", "digest_changed", "previous_digest",
               "digest", "entries_previous", "entries", "entries_added", "entries_removed",
               "fix_became_available", "status_changed", "severity_changed", "epss_moved", "kev_added"]
    write_rows(combined / "changes.csv", [{c: row.get(c, "") for c in columns} for row in changes])

    summary = {
        "built_at": utc_now(),
        "days": dates,
        "scans_total": len(tables["images"]),
        "scans_ok": sum(1 for r in tables["images"] if r["status"] == "ok"),
        "unique_images": len({r["image_key"] for r in tables["images"]}),
        "unique_digests": len({r["image_digest"] for r in tables["images"] if r["image_digest"]}),
        "finding_rows": len(tables["findings"]),
        "distinct_vulnerability_ids": len({r["vulnerability_id"] for r in tables["findings"]}),
        "distinct_cves": len({r["vulnerability_id"] for r in tables["findings"] if r["id_type"] == "CVE"}),
        "kev_cves": len({r["cve_id"] for r in tables["intel"] if r["kev"] == "True"}),
        "fixed_panel_digest_changes": sum(1 for c in changes if c.get("digest_changed") is True),
    }
    write_json(combined / "summary.json", summary)
    datasheet = (Path(__file__).resolve().parent / "datasheet.md").read_text(encoding="utf-8")
    numbers = "\n".join(f"- `{key}`: {value}" for key, value in summary.items())
    (combined / "readme.md").write_text(datasheet + "\n## Collected so far\n" + numbers + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
