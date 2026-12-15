#!/usr/bin/env python3
"""Decide which batch 11 images to run, and record every substitution.

Batch 11 is a new held-out set (BATCH11_ORDER in recipes.py), run under the standard
batch 1-7 schedule with batch 9's workload and egress sink. A primary image is run
unless the evidence says it cannot be:
  - its image_key or its digest is already in an earlier batch (a repeat);
  - its arm64 pull failed, or the pulled image is not arm64 (prefetch-batch11.json);
  - the local tag no longer resolves to the digest the prefetch recorded (re-pulled or
    removed since: not the image that was checked), which pins every image to the
    digest it was checked with;
  - it has no check_batch11.py report, or that report found a problem (it did not start,
    the workload got no replies, RT-AB-EGRESS did not reach the dummy server, Falco
    logged no connect, the admin/log/shell prerequisites failed);
  - a completed run of it failed.
Each rejected primary is replaced by the next reserve (BATCH11_RESERVES, in order) that
is itself usable and not already in use; the pairing is written to
datasets/runtime/substitutions.csv. A reserve is only usable once it has been pulled and
checked like a primary.

Idempotent: reads the prefetch record, the earlier batches' keys and digests, the check
reports and each raw/<key>/status.json, and can be re-run after every pass of the batch.
Writes datasets/runtime/batch11-plan.json; --print-queue lists the keys to run.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recipes import BATCH11_ORDER, BATCH11_RESERVES, RECIPES  # noqa: E402
from rt_common import RAW_ROOT, RUNTIME_ROOT, docker, log_event, read_json, utc_now  # noqa: E402

THIS_BATCH = "batch11"
TARGET = len(BATCH11_ORDER)
PREFETCH = RUNTIME_ROOT / "prefetch-batch11.json"
CHECKS = RUNTIME_ROOT.parents[1] / "artifacts" / "runtime-recipe-checks" / "batch11"
# Same repository + same software version as an earlier image = not new (version_check.py).
VERSION_CHECK = RUNTIME_ROOT.parents[1] / "artifacts" / "runtime-batch11-14" / "version-check.json"
SUBS_FIELDS = ["replaced_image_key", "replaced_tag", "reason", "replacement_image_key", "replacement_tag",
               "decided_at", "batch"]


def earlier_rows() -> list[dict[str, str]]:
    """Every images.csv row of a batch other than this one, from the table and the snapshots."""
    rows: list[dict[str, str]] = []
    for path in [RUNTIME_ROOT / "images.csv", *sorted((RUNTIME_ROOT / "archive").glob("batch1-*/images.csv"))]:
        if path.is_file():
            with path.open(encoding="utf-8", newline="") as handle:
                rows += [r for r in csv.DictReader(handle) if (r.get("batch") or "batch1") != THIS_BATCH]
    return rows


def local_digests(tag: str) -> list[str]:
    out = docker("image", "inspect", "--format", "{{json .RepoDigests}}", tag)
    if out.returncode != 0:
        return []
    try:
        return json.loads(out.stdout.strip() or "[]") or []
    except json.JSONDecodeError:
        return []


def check_report(key: str) -> dict:
    return read_json(CHECKS / f"{key}-check.json", {}) or {}


def status_of(key: str) -> dict:
    return read_json(RAW_ROOT / key / "status.json", {}) or {}


def usable(key: str, prefetch: dict, digests: dict[str, str], keys: dict[str, str]) -> tuple[bool, str, dict]:
    tag = RECIPES[key]["tag"]
    entry = (prefetch.get("images") or {}).get(tag) or {}
    facts = {"tag": tag, "prefetch_digest": entry.get("repo_digest"), "prefetch_status": entry.get("status")}
    if key in keys:
        return False, f"image_key already monitored by an earlier batch ({keys[key]})", facts
    if not entry:
        return False, "not pulled: no prefetch record for the tag", facts
    if entry.get("status") != "ok":
        return False, f"pull failed or not arm64: {entry.get('status')} {str(entry.get('error'))[:200]}", facts
    if entry.get("architecture") != "arm64":
        return False, f"no arm64 build (architecture {entry.get('architecture')})", facts
    digest = entry.get("repo_digest")
    if digest in digests:
        return False, f"same digest as an earlier batch ({digests[digest]}, {digest})", facts
    version = (read_json(VERSION_CHECK, {}) or {}).get(tag) or {}
    facts["version"] = version.get("version")
    if version.get("same_version_as"):
        return False, f"same software version as earlier image {version['same_version_as']} ({version.get('version')})", facts
    local = local_digests(tag)
    facts["local_digests"] = local
    if digest not in local:
        return False, f"local {tag} is {local or 'absent'}, not the prefetched digest {digest}", facts
    report = check_report(key)
    facts["check"] = {"finished_at": report.get("finished_at"), "ok": report.get("ok"),
                      "image_id": report.get("image_id")}
    if not report:
        return False, "no check_batch11.py report", facts
    if not report.get("ok"):
        return False, f"check_batch11.py found problems: {'; '.join(report.get('problems') or [])[:400]}", facts
    status = status_of(key)
    if status.get("phase") == "failed":
        return False, f"run failed: {str(status.get('error'))[:300]}", facts
    return True, "", facts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--print-queue", action="store_true", help="print the keys to run, one per line")
    args = parser.parse_args()
    prefetch = read_json(PREFETCH, {}) or {}
    if not prefetch.get("finished_at"):
        print(f"{PREFETCH.name} has no finished_at: the prefetch is still running, so no plan is written",
              file=sys.stderr)
        return 2
    rows = earlier_rows()
    digests = {r["image_digest"]: f"{r.get('batch') or 'batch1'}:{r['image_key']}" for r in rows if r.get("image_digest")}
    keys = {r["image_key"]: f"{r.get('batch') or 'batch1'}:{r.get('tag')}" for r in rows if r.get("image_key")}

    selected: list[str] = []
    rejected: dict[str, str] = {}
    facts: dict[str, dict] = {}
    for key in BATCH11_ORDER:
        ok, reason, facts[key] = usable(key, prefetch, digests, keys)
        (selected.append(key) if ok else rejected.update({key: reason}))

    substitutions: list[dict[str, str]] = []
    reserve_pool = list(BATCH11_RESERVES)
    for key in BATCH11_ORDER:
        if key not in rejected or len(selected) >= TARGET:
            continue
        replacement, replacement_reason = "", ""
        while reserve_pool:
            candidate = reserve_pool.pop(0)
            ok, reason, facts[candidate] = usable(candidate, prefetch, digests, keys)
            if ok:
                replacement = candidate
                selected.append(candidate)
                break
            rejected.setdefault(candidate, reason)
            replacement_reason = reason
        substitutions.append({
            "replaced_image_key": key, "replaced_tag": RECIPES[key]["tag"], "reason": rejected[key],
            "replacement_image_key": replacement, "replacement_tag": RECIPES[replacement]["tag"] if replacement else "",
            "decided_at": utc_now(), "batch": THIS_BATCH,
        })
        if not replacement:
            substitutions[-1]["reason"] = (f"{rejected[key]}; no reserve left"
                                           + (f" (last reserve: {replacement_reason})" if replacement_reason else ""))

    # This run is authoritative for its own batch's substitution rows; every other batch's
    # rows are kept exactly as they are.
    subs_path = RUNTIME_ROOT / "substitutions.csv"
    existing: list[dict[str, str]] = []
    if subs_path.is_file():
        with subs_path.open(encoding="utf-8", newline="") as handle:
            existing = list(csv.DictReader(handle))
    others = [r for r in existing if (r.get("batch") or "batch1") != THIS_BATCH]
    mine_before = [r for r in existing if (r.get("batch") or "batch1") == THIS_BATCH]
    mine = sorted(substitutions, key=lambda r: (BATCH11_ORDER.index(r["replaced_image_key"]), r["replacement_image_key"]))
    # Keep the first decision time of a pairing that has not changed, so re-planning after
    # every pass does not rewrite the table.
    first = {(r["replaced_image_key"], r["replacement_image_key"]): r for r in mine_before}
    mine = [first.get((r["replaced_image_key"], r["replacement_image_key"]), r) for r in mine]
    if [dict(r) for r in mine] != [dict(r) for r in mine_before]:
        with subs_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, SUBS_FIELDS)
            writer.writeheader()
            writer.writerows(others + mine)

    plan = {"generated_at": utc_now(), "batch": THIS_BATCH, "target_images": TARGET,
            "schedule": "standard batch 1-7 schedule (scenarios.build_schedule); no scenario plan",
            "additions": ["workload (workload.py)", "egress_sink (egress_sink.py)"],
            "selected": selected, "rejected": rejected, "substitutions": mine, "reserves_unused": reserve_pool,
            "images": facts, "phases": {k: status_of(k).get("phase") for k in selected}}
    (RUNTIME_ROOT / "batch11-plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    for row in substitutions:
        if (row["replaced_image_key"], row["replacement_image_key"]) not in first:
            log_event("plan", f"{row['replaced_image_key']} ({row['replaced_tag']}): {row['reason']}",
                      f"substituted with {row['replacement_image_key'] or '(no reserve left)'}",
                      "recorded in substitutions.csv", batch=THIS_BATCH)
    if args.print_queue:
        print("\n".join(selected))
        return 0
    print(f"selected {len(selected)}/{TARGET}: {selected}")
    print(f"rejected: {rejected}" if rejected else "rejected: none")
    print(f"substitutions: {[(r['replaced_image_key'], r['replacement_image_key']) for r in mine]}")
    print(f"reserves unused: {reserve_pool}")
    return 0 if selected else 1


if __name__ == "__main__":
    raise SystemExit(main())
