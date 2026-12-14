#!/usr/bin/env python3
"""Decide which batch 9 runs can go ahead, and record why any cannot.

Batch 9 reruns the batch 8 panel (as <key>-b9) under the same protocol and the same
scenario plan (batch8-scenario-plan.json), adding two things only: a per-application
workload driven from the host (workload.py) and a dummy outside server on each run's
internal network that egress scenarios reach (egress_sink.py). As in batch 8 there is
no prefetch and no reserve list: a run <key>-b9 is selected unless the evidence says
it cannot be:

  - its base image <key> has no completed earlier run to rerun;
  - the local tag no longer resolves to the digest that earlier run recorded (the
    image was re-pulled or removed, so it is not the image the plan was made for);
  - the scenario plan has no cell for it, or its schedule cannot be built;
  - a completed batch 9 run of it failed.

Idempotent: reads the scenario plan, each raw/<key>/status.json and Docker's local
images, and can be re-run after every pass. Writes datasets/runtime/batch9-plan.json;
--print-queue lists the keys to run.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recipes import BATCH9_ORDER, RECIPES  # noqa: E402
from rt_common import RAW_ROOT, RUNTIME_ROOT, docker, log_event, read_json, utc_now  # noqa: E402
from scenarios import schedule_for  # noqa: E402

THIS_BATCH = "batch9"


def status_of(key: str) -> dict:
    return read_json(RAW_ROOT / key / "status.json", {}) or {}


def local_digests(tag: str) -> list[str]:
    out = docker("image", "inspect", "--format", "{{json .RepoDigests}}", tag)
    if out.returncode != 0:
        return []
    try:
        return json.loads(out.stdout.strip() or "[]") or []
    except json.JSONDecodeError:
        return []


def usable(key: str, plan: dict) -> tuple[bool, str, dict]:
    recipe = RECIPES[key]
    base = recipe["reuses"]
    earlier = status_of(base)
    facts = {"reuses": base, "tag": recipe["tag"], "earlier_batch": earlier.get("batch") or "batch1",
             "earlier_digest": earlier.get("image_digest")}
    if earlier.get("phase") != "complete" or not earlier.get("image_digest"):
        return False, f"base image {base} has no completed earlier run (phase {earlier.get('phase')})", facts
    local = local_digests(recipe["tag"])
    facts["local_digests"] = local
    if earlier["image_digest"] not in local:
        return False, (f"local {recipe['tag']} is {local or 'absent'}, not the digest the earlier run recorded "
                       f"({earlier['image_digest']})"), facts
    if base not in (plan.get("per_image") or {}):
        return False, f"the scenario plan has no cell for {base}", facts
    seed = int(hashlib.sha256(f"porygon-runtime:{key}".encode()).hexdigest()[:8], 16)
    try:
        schedule_for(recipe, seed, RUNTIME_ROOT)
    except (ValueError, KeyError) as exc:
        return False, f"schedule cannot be built: {exc}", facts
    status = status_of(key)
    if status.get("phase") == "failed":
        return False, f"run failed: {str(status.get('error'))[:300]}", facts
    return True, "", facts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--print-queue", action="store_true", help="print the keys to run, one per line")
    args = parser.parse_args()
    plan_file = RECIPES[BATCH9_ORDER[0]]["scenario_plan"]
    plan_path = RUNTIME_ROOT / plan_file
    if not plan_path.is_file():
        print(f"{plan_path} is missing: it is batch 8's plan, which batch 9 reuses", file=sys.stderr)
        return 2
    raw = plan_path.read_bytes()
    plan = json.loads(raw)

    selected: list[str] = []
    rejected: dict[str, str] = {}
    facts: dict[str, dict] = {}
    for key in BATCH9_ORDER:
        ok, reason, facts[key] = usable(key, plan)
        (selected.append(key) if ok else rejected.update({key: reason}))

    record = {"generated_at": utc_now(), "batch": THIS_BATCH, "target_images": len(BATCH9_ORDER),
              "scenario_plan": {"file": plan_file, "sha256": hashlib.sha256(raw).hexdigest(),
                                "generated_at": plan.get("generated_at")},
              "selected": selected, "rejected": rejected, "substitutions": [],
              "substitution_policy": "none: every plan cell is tied to one image, so a run that cannot "
                                     "go ahead is recorded here and not replaced",
              "images": facts, "phases": {k: status_of(k).get("phase") for k in selected}}
    (RUNTIME_ROOT / "batch9-plan.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    for key, reason in rejected.items():
        log_event("plan", f"{key}: {reason}", "not run (batch 9 has no reserves)", "recorded in batch9-plan.json",
                  batch=THIS_BATCH)
    if args.print_queue:
        print("\n".join(selected))
        return 0
    print(f"selected {len(selected)}/{len(BATCH9_ORDER)}")
    print(f"rejected: {rejected}" if rejected else "rejected: none")
    print(f"scenario plan sha256 {record['scenario_plan']['sha256'][:16]} ({plan.get('generated_at')})")
    return 0 if selected else 1


if __name__ == "__main__":
    raise SystemExit(main())
