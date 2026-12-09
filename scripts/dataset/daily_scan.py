#!/usr/bin/env python3
"""Scan the day's image panel through Porygon's real scan path.

For each image: pull (linux/amd64) -> create a never-started container so the
collector records the image identity -> request a Porygon scan with a per-day
scan reference -> wait for the scanner service to finish -> remove the container.

Every outcome, including failures, is recorded in <day>/status.json. Nothing is
retried silently and nothing is filled in. Rerunning the same day resumes:
images whose scan already completed are skipped.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DEFAULT_BASE_URL,
    ApiError,
    api,
    backend_finding_count,
    scan_record,
    day_dir,
    day_number,
    images_for_day,
    load_panel,
    parse_date,
    read_json,
    run,
    utc_now,
    write_json,
)

IDENTITY_WAIT_SECONDS = 120
SCAN_WAIT_SECONDS = 4200  # above the dataset Trivy timeout (3600 s, see Makefile) plus EPSS/KEV fetch
POLL_SECONDS = 5


def repo_name(tag: str) -> str:
    name = tag.split(":", 1)[0]
    return name if "/" in name else name  # official images: docker reports e.g. "python@sha256:..."


def inspect_image(tag: str) -> dict:
    result = run(["docker", "image", "inspect", tag])
    if result.returncode != 0:
        raise RuntimeError(f"docker image inspect failed: {result.stderr.strip()[:500]}")
    return json.loads(result.stdout)[0]


def pick_repo_digest(info: dict, tag: str) -> str | None:
    wanted = repo_name(tag)
    for value in info.get("RepoDigests") or []:
        name = value.split("@", 1)[0]
        if name in (wanted, f"docker.io/library/{wanted}", f"library/{wanted}"):
            return value
    return None


def container_name(tag: str, day: str) -> str:
    return "porygon-dataset-" + re.sub(r"[^a-z0-9]+", "-", tag.lower()) + "-" + day


def scan_one(tag: str, panel_name: str, day: str, platform: str, base: str, attempt: int = 1) -> dict:
    # Porygon returns an existing scan (even a failed one) for the same scan reference,
    # so each retry gets its own reference. Earlier failed attempts stay in Porygon and
    # in status.json under previous_attempts.
    reference = f"daily-{day}" if attempt == 1 else f"daily-{day}-retry{attempt}"
    record: dict = {"tag": tag, "panel": panel_name, "platform_requested": platform, "started_at": utc_now(),
                    "scan_reference": reference}

    pull = run(["docker", "pull", "--platform", platform, tag], timeout=3600)
    record["pulled_at"] = utc_now()
    # Docker reports whether the local copy (e.g. from prefetch) was already current.
    if "Image is up to date" in pull.stdout:
        record["pull_result"] = "already_current"
    elif "Downloaded newer image" in pull.stdout:
        record["pull_result"] = "downloaded"
    if pull.returncode != 0:
        return record | {"status": "pull_failed", "error": pull.stderr.strip()[-1000:]}

    info = inspect_image(tag)
    digest = pick_repo_digest(info, tag)
    record |= {
        "image_id": info.get("Id"),
        "image_digest": digest,
        "architecture": info.get("Architecture"),
        "os": info.get("Os"),
        "image_created": info.get("Created"),
    }
    if f"{info.get('Os')}/{info.get('Architecture')}" != platform:
        return record | {"status": "platform_mismatch", "error": f"pulled {info.get('Os')}/{info.get('Architecture')}"}
    if not digest:
        return record | {"status": "no_repo_digest", "error": f"RepoDigests={info.get('RepoDigests')}"}

    name = container_name(tag, day)
    run(["docker", "rm", "--force", name])
    created = run(["docker", "create", "--platform", platform, "--name", name,
                   "--label", "porygon.dataset=1", "--network", "none", tag])
    if created.returncode != 0:
        return record | {"status": "create_failed", "error": created.stderr.strip()[-1000:]}

    try:
        payload = {
            "image_digest": digest,
            "requested_by": "dataset-collector",
            "scan_reference": reference,
            "note": f"daily vulnerability dataset; tag={tag}; panel={panel_name}",
            "scanner_name": "trivy",
            "scanner_version": "0.72.0",
        }
        scan = None
        deadline = time.monotonic() + IDENTITY_WAIT_SECONDS
        while scan is None:
            try:
                scan = api("POST", f"{base}/operator/v1/image-scans", operator=True, payload=payload)
            except ApiError as exc:
                # 404 means the collector has not delivered the container event yet.
                if exc.status != 404 or time.monotonic() > deadline:
                    return record | {"status": "scan_request_failed", "error": str(exc)}
                time.sleep(POLL_SECONDS)
        record["scan_id"] = scan["scan_id"]
        record["scan_requested_at"] = utc_now()

        deadline = time.monotonic() + SCAN_WAIT_SECONDS
        while True:
            current = scan_record(base, scan["scan_id"], digest)
            status = current["status"]
            if status in ("completed", "failed"):
                break
            if time.monotonic() > deadline:
                return record | {"status": "scan_timeout", "error": f"last status {status}"}
            time.sleep(POLL_SECONDS)
        record["scan_finished_at"] = utc_now()
        if status == "failed":
            return record | {"status": "scan_failed",
                             "error": f"{current.get('error_code')}: {current.get('error_message')}"}
        return record | {"status": "ok", "error": None,
                         "finding_rows_in_backend": backend_finding_count(scan["scan_id"])}
    finally:
        run(["docker", "rm", "--force", name])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--date", help="collection date YYYY-MM-DD (default: today)")
    parser.add_argument("--only", action="append", help="scan only this tag (repeatable), e.g. for a dry run")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    args = parser.parse_args()

    panel = load_panel()
    on = parse_date(args.date)
    day = on.isoformat()
    number = day_number(panel, on)
    images = images_for_day(panel, on)
    if args.only:
        images = [item for item in images if item["tag"] in args.only]
        if not images:
            raise SystemExit(f"--only tags are not in the panel for {day}")
    print(f"Day {number} ({day}): {len(images)} image(s)")

    out = day_dir(on)
    status_path = out / "status.json"
    status = read_json(status_path, default={"date": day, "day_number": number, "images": {}})

    for item in images:
        tag = item["tag"]
        previous = status["images"].get(tag)
        if previous and previous.get("status") == "ok":
            print(f"  skip  {tag:24} already scanned ({previous['scan_id']})")
            continue
        print(f"  scan  {tag:24} ...", flush=True)
        attempt = (previous or {}).get("attempts", 0) + 1
        try:
            record = scan_one(tag, item["panel"], day, panel["platform"], args.base_url.rstrip("/"), attempt)
        except Exception as exc:  # recorded, never hidden
            record = {"tag": tag, "panel": item["panel"], "status": "error", "error": repr(exc)[:1000]}
        record["attempts"] = attempt
        if previous:
            history = previous.pop("previous_attempts", [])
            record["previous_attempts"] = history + [previous]
        status["images"][tag] = record
        write_json(status_path, status)
        print(f"        {record['status']}" + (f": {record['error'][:200]}" if record.get("error") else
                                                f" ({record.get('finding_rows_in_backend')} CVE rows)"))

    day_images = images_for_day(panel, on)
    done = sum(1 for i in day_images if status["images"].get(i["tag"], {}).get("status") == "ok")
    print(f"Done: {done}/{len(day_images)} ok for the day. Status: {status_path}")
    return 0 if all(status["images"].get(i["tag"], {}).get("status") == "ok" for i in images) else 1


if __name__ == "__main__":
    raise SystemExit(main())
