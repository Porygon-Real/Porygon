#!/usr/bin/env python3
"""Download a collection day's images ahead of time (e.g. the night before).

Only Docker is needed; Porygon does not have to be running. This saves download
time only. It does not decide what gets scanned: on the collection day,
daily_scan.py pulls every image again, and Docker fetches anything that changed on
Docker Hub overnight. The digest that is scanned and recorded is the one present
at scan time.

A log of what was prefetched (time and digest) is written to
datasets/vuln-daily/prefetch/<date>.json for provenance.
"""
from __future__ import annotations

import argparse
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATASET_ROOT, day_number, images_for_day, load_panel, run, utc_now, write_json  # noqa: E402
from daily_scan import inspect_image, pick_repo_digest  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--date", help="collection date to prefetch for, YYYY-MM-DD (default: tomorrow)")
    args = parser.parse_args()

    panel = load_panel()
    on = date.fromisoformat(args.date) if args.date else date.today() + timedelta(days=1)
    images = images_for_day(panel, on)
    print(f"Prefetching {len(images)} image(s) for day {day_number(panel, on)} ({on.isoformat()})")

    log = {"collection_date": on.isoformat(), "platform": panel["platform"], "started_at": utc_now(), "images": {}}
    for item in images:
        tag = item["tag"]
        print(f"  pull  {tag:24} ...", flush=True)
        result = run(["docker", "pull", "--platform", panel["platform"], tag], timeout=3600)
        entry = {"panel": item["panel"], "finished_at": utc_now()}
        if result.returncode == 0:
            info = inspect_image(tag)
            entry |= {"status": "ok", "image_digest": pick_repo_digest(info, tag), "image_id": info.get("Id"),
                      "architecture": info.get("Architecture")}
        else:
            entry |= {"status": "pull_failed", "error": result.stderr.strip()[-500:]}
        log["images"][tag] = entry
        print(f"        {entry['status']}")
    log["finished_at"] = utc_now()
    write_json(DATASET_ROOT / "prefetch" / f"{on.isoformat()}.json", log)

    failed = [t for t, e in log["images"].items() if e["status"] != "ok"]
    print("All images downloaded." if not failed else f"Failed (will be retried at scan time): {failed}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
