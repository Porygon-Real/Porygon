#!/usr/bin/env python3
"""Learning-only pass for batch 13: measure what each new image runs, outside the dataset.

Batch 8 chose each image's living-off-the-land (LOTL) and novel-tool commands from that
image's baseline measured in an earlier batch. Batch 13's images have never run, so this
pass gives them one: each image runs exactly the learning phase of run_image.py (same
recipe, workload, egress sink, 30 min of learning with restarts at 10 and 20 min, the
same baseline build in Porygon) and then stops, with no test window. The plan is made
from what this pass recorded; the real batch 13 run then learns its own baseline again,
and every plan-driven window records whether its binaries are in THAT baseline
(scenarios.record_run_baseline_membership), exactly as batch 8 did.

Nothing is written under datasets/: raw files go to artifacts/runtime-batch13-baseline/raw/
<key>/ (status.json, baseline.json, learning-events.json, workload.json, egress-sink.log)
and the run log to artifacts/runtime-batch13-baseline/run-log.jsonl. Containers carry the
label porygon.runtime=batch13-baseline-<run id> and are removed by run_image.py. The
baseline the pass builds is an ordinary Porygon baseline for the image digest; the real
run builds and activates its own over its own learning window, so the two never mix.

    .venv/bin/python scripts/runtime/measure_batch13.py                 # every BATCH13_ORDER image
    .venv/bin/python scripts/runtime/measure_batch13.py mosquitto-1.5 ...   # named images only
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MEASURE_ROOT = ROOT / "artifacts" / "runtime-batch13-baseline"
os.environ["PORYGON_RT_RAW_ROOT"] = str(MEASURE_ROOT / "raw")
os.environ["PORYGON_RT_RUN_LOG"] = str(MEASURE_ROOT / "run-log.jsonl")
os.environ["PORYGON_RT_BATCH"] = "batch13-baseline"
# Porygon's internal API through api_bridge.py: the gateway answers 403 to /internal since
# Docker Desktop restarted on 2026-12-16 (see api_bridge.py).
os.environ.setdefault("PORYGON_RT_API_URL", "http://127.0.0.1:18000")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recipes import BATCH13_ORDER, BATCH13_RESERVES, RECIPES  # noqa: E402
from rt_common import RAW_ROOT, read_json, utc_now  # noqa: E402

BATCH = "batch13-baseline"
MIN_FREE_GB = 30
STAGGER_SECONDS = 20  # the same stagger run_batch.py uses between start-ups


def phase(key: str) -> str | None:
    return (read_json(RAW_ROOT / key / "status.json", {}) or {}).get("phase")


def one(key: str, learn_minutes: int) -> int:
    """Child process: the learning phase only. The recipe's plan fields are dropped, so the
    standard schedule is built and then cut to zero windows; no plan is needed yet."""
    import rt_common
    import run_image
    rt_common.BATCH = BATCH
    run_image.RECIPES[key] = {k: v for k, v in RECIPES[key].items() if k not in ("scenario_plan", "plan_key")}
    return run_image.Run(key, learn_minutes, 0, batch=BATCH).execute()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("keys", nargs="*", help="batch 13 keys (default: BATCH13_ORDER)")
    parser.add_argument("--parallel", type=int, default=4)
    parser.add_argument("--learn-minutes", type=int, default=30)
    parser.add_argument("--one", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.one:
        return one(args.one, args.learn_minutes)
    keys = args.keys or list(BATCH13_ORDER)
    unknown = [k for k in keys if k not in BATCH13_ORDER + BATCH13_RESERVES]
    if unknown:
        parser.error(f"not batch 13 keys: {unknown}")
    MEASURE_ROOT.mkdir(parents=True, exist_ok=True)
    import api_bridge
    if os.environ["PORYGON_RT_API_URL"] == api_bridge.URL and api_bridge.start() != 0:
        print("the API bridge did not start; nothing measured", flush=True)
        return 1
    logs = MEASURE_ROOT / "logs"
    logs.mkdir(exist_ok=True)
    queue = [k for k in keys if phase(k) not in ("complete", "failed")]
    running: dict[str, subprocess.Popen] = {}
    print(f"{utc_now()} measuring {len(queue)} image(s), {args.parallel} at a time: {queue}", flush=True)
    while queue or running:
        for key, proc in list(running.items()):
            if proc.poll() is not None:
                print(f"{utc_now()} finished {key} rc={proc.returncode} phase={phase(key)}", flush=True)
                del running[key]
        free_gb = shutil.disk_usage("/").free / 1e9
        if free_gb < MIN_FREE_GB:
            if queue:
                print(f"{utc_now()} free disk {free_gb:.1f} GB < {MIN_FREE_GB} GB: no further image started", flush=True)
            queue.clear()
        while queue and len(running) < args.parallel:
            key = queue.pop(0)
            handle = (logs / f"{key}.log").open("a", encoding="utf-8")
            running[key] = subprocess.Popen([sys.executable, "-u", __file__, "--one", key,
                                             "--learn-minutes", str(args.learn_minutes)],
                                            stdout=handle, stderr=subprocess.STDOUT, env=dict(os.environ))
            print(f"{utc_now()} started {key}", flush=True)
            time.sleep(STAGGER_SECONDS)
        time.sleep(10)
    phases = {k: phase(k) for k in keys}
    # The bridge goes round a gateway setting that is a teammate's, so it runs only while this
    # pass needs it (batch 12's pass left it running until the real run).
    if os.environ["PORYGON_RT_API_URL"] == api_bridge.URL:
        api_bridge.stop()
    print(f"{utc_now()} done; " + ", ".join(f"{k}={v}" for k, v in phases.items()), flush=True)
    return 0 if all(v == "complete" for v in phases.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
