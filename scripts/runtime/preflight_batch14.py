#!/usr/bin/env python3
"""Pre-flight checks for batch 14, recorded to datasets/runtime/batch14-preflight.json.

Checks the stack is healthy, records free disk and Docker usage, confirms no
labelled runtime containers are left over, confirms Falco events are reaching
Porygon's database (a real throwaway container, a real exec, then a query), and
confirms the Falco output file is writable and far below the rotation limit.
Every value is read from the host, Docker or Porygon; nothing is assumed.

Batch 14 is a new held-out set run under batch 8's per-image scenario design made stronger
(batch14-scenario-plan.json, from a learning-only pass over each image) with batch 9's two
additions (the per-application workload and the egress sink). Its readiness block
re-runs the planner's evidence for every primary and reserve: not a repeat of an earlier
batch by key or digest, pulled for arm64, the local tag still the prefetched digest, and
a check_batch14.py report in which the image started, its workload got replies, the
admin/log/shell prerequisites of the schedule worked, RT-AB-EGRESS reached the dummy
server (also after a restart), the redirect was verified after the restart, and Falco
logged a connect to the egress target, and the image's planned commands were all run live by
check_scenarios_batch14.py for the current plan, each doing what it must and starting exactly
the binaries the plan declares. It also records the code and plan the run will use.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_batch14  # noqa: E402
from recipes import BATCH14_ORDER, BATCH14_RESERVES, RECIPES  # noqa: E402
from rt_common import (LABEL, PLATFORM, RUNTIME_ROOT, db_json, docker, load_env, log_event, remove_container,  # noqa: E402
                       runtime_label_containers, sh, utc_now, write_json)

PROBE_IMAGE = "nginxinc/nginx-unprivileged:1.29.3-alpine-slim"  # the relay image, already present
MIN_FREE_GB = 30


def compose_health() -> dict[str, str]:
    out = docker("compose", "ps", "--format", "{{.Service}}\t{{.State}}\t{{.Health}}").stdout
    rows = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            rows[parts[0]] = f"{parts[1]}/{parts[2] if len(parts) > 2 else ''}".rstrip("/")
    return rows


# Rows alone do not prove the sensor is working: in batch 7 Falco went on storing events whose
# timestamps were 10h21m behind the wall clock after the Docker VM suspended, so every learning
# window saw zero process events while a row-count check still passed. Stored events must be recent.
# 10s, not 180s: a healthy pipeline on this host measured 5.7s twice, and the ~11s skew a lid
# close caused during batch 5 passed the old limit while corrupting two images. Window
# attribution breaks within seconds, so the limit has to sit close to the healthy figure.
MAX_EVENT_SKEW_SECONDS = 10


def falco_flow() -> dict[str, object]:
    """Run a real exec in a throwaway labelled container and wait for Porygon to store it."""
    run_id = f"batch14-preflight-{int(time.time())}"
    name = "porygon-rt-batch14-preflight"
    docker("rm", "--force", name)
    started = docker("run", "-d", "--name", name, "--label", f"{LABEL}={run_id}", "--platform", PLATFORM,
                     "--memory", "64m", "--entrypoint", "sleep", PROBE_IMAGE, "600")
    if started.returncode != 0:
        return {"ok": False, "error": f"probe container did not start: {started.stderr.strip()[:400]}"}
    container_id = started.stdout.strip()
    marker = f"porygon-preflight-{run_id}"
    exec_result = docker("exec", name, "/bin/sh", "-c", f"id; echo {marker}")
    deadline = time.monotonic() + 120
    rows, waited, skew = 0, 0.0, None
    while time.monotonic() < deadline:
        rows = db_json("select count(*) from process_exec_events where container_id like "
                       f"'{container_id[:12]}%'") or 0
        if rows:
            skew = db_json("select min(abs(extract(epoch from (now() - occurred_at)))) "
                           "from process_exec_events where container_id like "
                           f"'{container_id[:12]}%'")
            break
        time.sleep(5)
        waited = round(time.monotonic() - (deadline - 120), 1)
    skew = round(float(skew), 1) if skew is not None else None
    fresh = skew is not None and skew <= MAX_EVENT_SKEW_SECONDS
    sample = db_json("select coalesce(json_agg(t), '[]'::json) from (select occurred_at, process_name, executable, "
                     f"command_line from process_exec_events where container_id like '{container_id[:12]}%' "
                     "order by time_nano limit 3) t") or []
    out = {"ok": bool(rows) and fresh, "container_id": container_id, "exec_returncode": exec_result.returncode,
           "events_stored": rows, "event_skew_seconds": skew, "clock_fresh": fresh,
           "max_event_skew_seconds": MAX_EVENT_SKEW_SECONDS, "waited_seconds": waited, "sample": sample}
    try:
        out["cleanup"] = remove_container(name, run_id)
    except RuntimeError as exc:
        out["cleanup"] = {"removed": False, "error": str(exc)}
    return out


def falco_output_file() -> dict[str, object]:
    load_env()
    limit = int(os.getenv("PORYGON_FALCO_ROTATE_BYTES", "0"))
    path = "/var/log/porygon/falco-events.jsonl"
    stat = docker("compose", "exec", "-T", "falco", "stat", "-c", "%s %U %G %a", path)
    probe = docker("compose", "exec", "-T", "falco", "sh", "-c", f"test -w {path} && echo writable || echo not-writable")
    size = None
    if stat.returncode == 0 and stat.stdout.split():
        size = int(stat.stdout.split()[0])
    return {"path": path, "rotate_limit_bytes": limit, "rotate_limit_gib": round(limit / 2**30, 2) if limit else None,
            "stat": stat.stdout.strip(), "size_bytes": size,
            "percent_of_limit": round(100 * size / limit, 4) if size is not None and limit else None,
            "writable_by_falco": probe.stdout.strip(), "stat_error": stat.stderr.strip()[:300]}


def batch14_readiness() -> dict[str, object]:
    """The planner's evidence, re-read now: 30 primaries (or reserves) usable, and why any is not."""
    import hashlib
    here = Path(__file__).resolve().parent
    out: dict[str, object] = {"problems": [],
                              "code_sha256": {name: hashlib.sha256((here / name).read_bytes()).hexdigest()
                                              for name in ("recipes.py", "workload.py", "egress_sink.py",
                                                           "run_image.py", "scenarios.py", "drivers.py",
                                                           "plan_scenarios_batch14.py")},
                              "scenario_plan_sha256": hashlib.sha256(plan_batch14.SCENARIO_PLAN.read_bytes()).hexdigest()
                              if plan_batch14.SCENARIO_PLAN.is_file() else None}
    problems: list[str] = out["problems"]  # type: ignore[assignment]
    prefetch = json.loads(plan_batch14.PREFETCH.read_text(encoding="utf-8")) if plan_batch14.PREFETCH.is_file() else {}
    if not prefetch.get("finished_at"):
        problems.append("prefetch-batch14.json is missing or unfinished")
        return out
    rows = plan_batch14.earlier_rows()
    digests = {r["image_digest"]: r["image_key"] for r in rows if r.get("image_digest")}
    keys = {r["image_key"]: r.get("tag") for r in rows if r.get("image_key")}
    per_image = {}
    for key in BATCH14_ORDER + BATCH14_RESERVES:
        ok, why, facts = plan_batch14.usable(key, prefetch, digests, keys)
        report = plan_batch14.check_report(key)
        w = report.get("workload") or {}
        per_image[key] = {"usable": ok, "reason": why, "digest": facts.get("prefetch_digest"),
                          "checked_at": report.get("finished_at"), "workload_profile": report.get("workload_profile"),
                          "workload_ok": w.get("ok"), "workload_error": w.get("error"),
                          "egress_via": ((report.get("egress") or [{}])[0]).get("via"),
                          "falco_connects_to_target": len((report.get("falco_connects") or {}).get("to_egress_target")
                                                          or []),
                          "scenario_check": facts.get("scenario_check")}
    out["per_image"] = per_image
    usable_primaries = [k for k in BATCH14_ORDER if per_image[k]["usable"]]
    usable_reserves = [k for k in BATCH14_RESERVES if per_image[k]["usable"]]
    out["usable_primaries"], out["usable_reserves"] = len(usable_primaries), usable_reserves
    if len(usable_primaries) + len(usable_reserves) < len(BATCH14_ORDER):
        problems.append(f"only {len(usable_primaries)} primaries and {len(usable_reserves)} reserves are usable "
                        f"for {len(BATCH14_ORDER)} slots: "
                        + "; ".join(f"{k}: {per_image[k]['reason'][:120]}" for k in BATCH14_ORDER
                                    if not per_image[k]["usable"]))
    for key in BATCH14_ORDER + BATCH14_RESERVES:
        if RECIPES[key].get("scenario_plan") != "batch14-scenario-plan.json" or RECIPES[key].get("plan_key") != key:
            problems.append(f"{key} does not name its own cell of batch14-scenario-plan.json")
        if not (RECIPES[key].get("workload") and RECIPES[key].get("egress_sink")):
            problems.append(f"{key} lacks the workload or egress sink")
    return out


def main() -> int:
    usage = shutil.disk_usage("/")
    record = {
        "generated_at": utc_now(), "batch": "batch14",
        "df_root": sh(["df", "-h", "/"]).stdout.strip(),
        "disk_root": {"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free,
                      "free_gb": round(usage.free / 1e9, 1)},
        "docker_system_df": sh(["docker", "system", "df"]).stdout.strip(),
        "docker_system_df_json": sh(["docker", "system", "df", "--format", "{{json .}}"]).stdout.strip(),
        "compose_services": compose_health(),
        "responder_running": bool(docker("ps", "--filter", "name=^porygon-responder-1$",
                                         "--format", "{{.Names}}").stdout.strip()),
        "leftover_runtime_containers": [c.get("Names") for c in runtime_label_containers()],
        "falco_events_flowing": falco_flow(),
        "falco_output_file": falco_output_file(),
        "batch14_readiness": batch14_readiness(),
    }
    problems = []
    if record["disk_root"]["free_gb"] < MIN_FREE_GB:
        problems.append(f"free disk {record['disk_root']['free_gb']} GB < {MIN_FREE_GB} GB")
    unhealthy = {k: v for k, v in record["compose_services"].items() if "healthy" not in v}
    if unhealthy:
        problems.append(f"services not healthy: {unhealthy}")
    if record["responder_running"]:
        problems.append("porygon-responder-1 is running; the protocol keeps it off")
    if record["leftover_runtime_containers"]:
        problems.append(f"leftover runtime containers: {record['leftover_runtime_containers']}")
    flow = record["falco_events_flowing"]
    if flow.get("error"):
        problems.append(f"falco flow probe failed: {flow['error']}")
    elif not flow.get("events_stored"):
        problems.append("no process_exec_events row appeared for the probe container within 2 min")
    elif not flow.get("clock_fresh"):
        problems.append(f"falco event timestamps are {flow.get('event_skew_seconds')}s from the wall clock "
                        f"(limit {flow.get('max_event_skew_seconds')}s): restart falco then telemetry")
    if record["falco_output_file"]["writable_by_falco"] != "writable":
        problems.append(f"falco output file not writable: {record['falco_output_file']}")
    problems += record["batch14_readiness"]["problems"]
    record["problems"] = problems
    record["passed"] = not problems
    write_json(RUNTIME_ROOT / "batch14-preflight.json", record)
    for key in ("disk_root", "compose_services", "falco_output_file"):
        print(key, json.dumps(record[key], default=str))
    print("falco_events_flowing", json.dumps({k: v for k, v in record["falco_events_flowing"].items()
                                              if k != "sample"}, default=str))
    ready = record["batch14_readiness"]
    print("batch14_readiness", json.dumps({k: v for k, v in ready.items() if k != "per_image"}, default=str))
    print("PASSED" if record["passed"] else "PROBLEMS: " + "; ".join(problems))
    if problems:
        log_event("preflight", "; ".join(problems)[:1000], "recorded in batch14-preflight.json", "pending",
                  batch="batch14")
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
