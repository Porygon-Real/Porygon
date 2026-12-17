#!/usr/bin/env python3
"""Record batch 12's images as downloaded, without downloading anything.

Every batch 12 image (primaries and reserves) was downloaded with batches 11 to 14's set by
artifacts/runtime-batch11-14/paced_pull.py, whose results are in pull-results.json, and was
checked there to be new (version-check.json). This script writes
datasets/runtime/prefetch-batch12.json in the format plan_batch12.py reads (the same as
prefetch-batch11.json): for each tag, the arm64 status, image ID, repository digest and size
as the local Docker image reports them now, next to what the download recorded. A tag whose
local image is missing, is not arm64, or no longer matches the downloaded image ID is
recorded with a non-"ok" status, so the planner rejects it instead of running a different image.

    .venv/bin/python scripts/runtime/prefetch_batch12.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recipes import BATCH12_ORDER, BATCH12_RESERVES, RECIPES  # noqa: E402
from rt_common import RUNTIME_ROOT, docker, utc_now  # noqa: E402

PULLS = RUNTIME_ROOT.parents[1] / "artifacts" / "runtime-batch11-14" / "pull-results.json"
OUT = RUNTIME_ROOT / "prefetch-batch12.json"


def main() -> int:
    pulls = json.loads(PULLS.read_text(encoding="utf-8"))
    images, bad = {}, []
    for key in BATCH12_ORDER + BATCH12_RESERVES:
        tag = RECIPES[key]["tag"]
        pulled = pulls.get(tag) or {}
        res = docker("image", "inspect", "--format",
                     "{{.Id}}|{{.Architecture}}|{{.Os}}|{{.Size}}|{{json .RepoDigests}}", tag)
        entry = {"downloaded_at": pulled.get("at"), "downloaded_image_id": pulled.get("image_id"),
                 "download_record": str(PULLS.relative_to(RUNTIME_ROOT.parents[1])), "attempts": 0,
                 "finished_at": utc_now()}
        if res.returncode != 0 or pulled.get("status") != "ok":
            entry["status"] = f"not available locally ({res.stderr.strip()[:200]}) or download not ok ({pulled.get('status')})"
        else:
            image_id, arch, os_name, size, digests = res.stdout.strip().split("|", 4)
            repo_digest = next(iter(json.loads(digests) or []), None)
            entry.update({"image_id": image_id, "architecture": arch, "os": os_name, "size_bytes": int(size),
                          "repo_digest": repo_digest})
            if image_id != pulled.get("image_id"):
                entry["status"] = f"local image {image_id} is not the downloaded {pulled.get('image_id')}"
            elif arch != "arm64":
                entry["status"] = f"not arm64 ({arch})"
            else:
                entry["status"] = "ok"
        if entry["status"] != "ok":
            bad.append(tag)
        images[tag] = entry
    record = {"finished_at": utc_now(), "batch": "batch12",
              "note": "no download here: recorded from the local images and the batches 11-14 download",
              "images": dict(sorted(images.items()))}
    OUT.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"recorded {len(images)} tags in {OUT.name}; not ok: {bad or 'none'}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
