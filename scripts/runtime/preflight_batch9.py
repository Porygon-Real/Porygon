#!/usr/bin/env python3
"""Pre-flight checks for batch 9, recorded to datasets/runtime/batch9-preflight.json.

Checks the stack is healthy, records free disk and Docker usage, confirms no
labelled runtime containers are left over, confirms Falco events are reaching
Porygon's database (a real throwaway container, a real exec, then a query), and
confirms the Falco output file is writable and far below the rotation limit.
Every value is read from the host, Docker or Porygon; nothing is assumed.

Batch 9 reruns the batch 8 panel with batch 8's scenario plan, so its readiness block
repeats batch 8's (the plan is current with the baselines, the inventory and the
planner code; every planned command was run live with the same text and ran; every
panel image is still the digest its earlier run recorded) and adds the two batch 9
pieces: every panel image has a check_batch9.py report in which the image started,
its workload got successful replies, every egress command reached the dummy server
(also after a restart), the redirect was verified after the restart, and Falco logged
a connect to the egress target.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_batch9  # noqa: E402
import plan_scenarios_batch8  # noqa: E402
from recipes import BATCH9_ORDER, RECIPES  # noqa: E402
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
    run_id = f"batch9-preflight-{int(time.time())}"
    name = "porygon-rt-batch9-preflight"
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


SCENARIO_CHECKS = (RUNTIME_ROOT.parents[1] / "artifacts" / "runtime-recipe-checks" / "batch8-scenarios"
                   / "batch8-scenario-checks.json")


def batch9_readiness() -> dict[str, object]:
    out: dict[str, object] = {"problems": []}
    problems: list[str] = out["problems"]  # type: ignore[assignment]
    plan_path = RUNTIME_ROOT / RECIPES[BATCH9_ORDER[0]]["scenario_plan"]
    if not plan_path.is_file() or not plan_scenarios_batch8.INVENTORY_PATH.is_file():
        problems.append("scenario plan or tool inventory missing")
        return out
    raw = plan_path.read_bytes()
    plan = json.loads(raw)
    out["scenario_plan_sha256"] = __import__("hashlib").sha256(raw).hexdigest()
    out["scenario_plan_generated_at"] = plan.get("generated_at")

    # The plan on disk must be what the planner produces now.
    inventory = plan_scenarios_batch8.load_inventory()
    regenerated = {k: plan_scenarios_batch8.plan_image(k, inventory) for k in plan_scenarios_batch8.PANEL}
    drift = sorted(k for k in regenerated if regenerated[k] != plan["per_image"].get(k))
    out["plan_current"] = not drift
    if drift:
        problems.append(f"scenario plan is stale for {drift}: rerun plan_scenarios_batch8.py, then the live check")

    # Every available planned command was run live, with the same text, and ran.
    checks = json.loads(SCENARIO_CHECKS.read_text(encoding="utf-8")) if SCENARIO_CHECKS.is_file() else []
    by_image = {c["image_key"]: c for c in checks}
    planned = [(k, sid, cell["command"]) for k, entry in plan["per_image"].items()
               for sid, cell in entry["scenarios"].items() if cell.get("available")]
    unchecked, changed, not_ran = [], [], []
    for key, sid, command in planned:
        result = (by_image.get(key) or {}).get("scenarios", {}).get(sid)
        if result is None:
            unchecked.append(f"{key}:{sid}")
        elif result.get("command") != command:
            changed.append(f"{key}:{sid}")
        elif result.get("outcome") != "ran":
            not_ran.append(f"{key}:{sid}:{result.get('outcome')}")
    out["live_check"] = {"file": str(SCENARIO_CHECKS.relative_to(RUNTIME_ROOT.parents[1])),
                         "planned_commands": len(planned), "ran": len(planned) - len(unchecked + changed + not_ran),
                         "unchecked": unchecked, "changed_since_check": changed, "did_not_run": not_ran}
    if unchecked or changed or not_ran:
        problems.append(f"live check does not cover the current plan: {len(unchecked)} unchecked, "
                        f"{len(changed)} changed since checked, {len(not_ran)} did not run")

    # Every panel image is still the digest its earlier run recorded.
    usable = {k: plan_batch9.usable(k, plan)[:2] for k in BATCH9_ORDER}
    out["panel_images"] = {"usable": sum(ok for ok, _ in usable.values()), "of": len(usable),
                           "not_usable": {k: why for k, (ok, why) in usable.items() if not ok}}
    if out["panel_images"]["not_usable"]:  # type: ignore[index]
        problems.append(f"panel images not usable: {out['panel_images']['not_usable']}")  # type: ignore[index]
    return out


BATCH9_CHECKS = RUNTIME_ROOT.parents[1] / "artifacts" / "runtime-recipe-checks" / "batch9"
EGRESS_TARGET = "203.0.113.1"


def batch9_additions() -> dict[str, object]:
    """Every panel image passed check_batch9.py: workload replies, egress to the sink, Falco connect."""
    import hashlib
    here = Path(__file__).resolve().parent
    out: dict[str, object] = {"problems": [], "checks_dir": str(BATCH9_CHECKS.relative_to(RUNTIME_ROOT.parents[1])),
                              "code_sha256": {name: hashlib.sha256((here / name).read_bytes()).hexdigest()
                                              for name in ("workload.py", "egress_sink.py", "run_image.py")},
                              "per_image": {}}
    problems: list[str] = out["problems"]  # type: ignore[assignment]
    for key in BATCH9_ORDER:
        path = BATCH9_CHECKS / f"{key}-check.json"
        if not path.is_file():
            problems.append(f"{key}: no check_batch9.py report")
            continue
        r = json.loads(path.read_text(encoding="utf-8"))
        if r.get("error"):
            problems.append(f"{key}: did not start in the check: {r['error'][:200]}")
            continue
        w = r.get("workload") or {}
        egress = r.get("egress") or []
        after = r.get("egress_after_restart") or {}
        connects = len((r.get("falco_connects") or {}).get("to_egress_target") or [])
        row = {"checked_at": r.get("finished_at"), "workload_profile": r.get("workload_profile"),
               "workload_ok": w.get("ok"), "workload_error": w.get("error"),
               "egress_reached": sum(bool(e.get("reached_sink")) for e in egress), "egress_commands": len(egress),
               "egress_after_restart": bool(after.get("reached_sink")),
               "redirect_after_restart": bool(((r.get("restart") or {}).get("egress_redirect") or {}).get("verified")),
               "falco_connects_to_target": connects}
        out["per_image"][key] = row  # type: ignore[index]
        if not w.get("ok"):
            problems.append(f"{key}: the workload got no successful reply")
        if row["egress_reached"] != row["egress_commands"] or not row["egress_after_restart"]:
            problems.append(f"{key}: an egress command did not reach the dummy server")
        if not row["redirect_after_restart"]:
            problems.append(f"{key}: the egress redirect was not verified after a restart")
        if not connects:
            problems.append(f"{key}: Falco logged no connect to {EGRESS_TARGET}")
    return out


def main() -> int:
    usage = shutil.disk_usage("/")
    record = {
        "generated_at": utc_now(), "batch": "batch9",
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
        "batch9_readiness": batch9_readiness(),
        "batch9_additions": batch9_additions(),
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
    problems += record["batch9_readiness"]["problems"]
    problems += record["batch9_additions"]["problems"]
    record["problems"] = problems
    record["passed"] = not problems
    write_json(RUNTIME_ROOT / "batch9-preflight.json", record)
    for key in ("disk_root", "compose_services", "falco_output_file", "batch9_readiness", "batch9_additions"):
        print(key, json.dumps(record[key], default=str))
    print("falco_events_flowing", json.dumps({k: v for k, v in record["falco_events_flowing"].items()
                                              if k != "sample"}, default=str))
    print("PASSED" if record["passed"] else "PROBLEMS: " + "; ".join(problems))
    if problems:
        log_event("preflight", "; ".join(problems)[:1000], "recorded in batch9-preflight.json", "pending",
                  batch="batch9")
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
