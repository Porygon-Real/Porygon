#!/usr/bin/env python3
"""Run every batch 14 planned command once against a throwaway container, and measure it.

Reads datasets/runtime/batch14-scenario-plan.json, starts each image exactly as
run_image.py does (internal network, optional sidecar, egress sink and redirect,
healthcheck, relay), and runs every available plan cell through /bin/sh as run_action
does (default user, 55 s limit). For each command it records:

  * the outcome against what the scenario must do: an egress reached the dummy server, an
    exfiltration POSTed to it, a credential read read every target (by name only: the
    contents go to /dev/null), a chain printed every step, a hard negative exited 0;
  * the processes the command REALLY started, from Porygon's own exec events: the command
    is prefixed with a ": porygon-scncheck-<n>" no-op, the event carrying that marker is the
    command's own shell, and every exec below it (by host pid and parent pid) is compared
    with the binaries the plan declares. A process the plan does not declare (the batch 8
    "| head" case) or a declared binary that never ran is a problem, because the run records
    baseline membership only for declared binaries.

Nothing touches datasets/: container files, the report and the run log go under
artifacts/runtime-recipe-checks/batch14-scenarios/ (git-ignored). Containers carry the label
porygon.runtime=scenario-check-b14-<id> and are removed afterwards. Porygon stores these
throwaway containers' exec events like any other container's, as in batches 8 and 9.

    .venv/bin/python scripts/runtime/check_scenarios_batch14.py               # every planned primary
    .venv/bin/python scripts/runtime/check_scenarios_batch14.py mosquitto-1.5 ...
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_ROOT = ROOT / "artifacts" / "runtime-recipe-checks" / "batch14-scenarios"
os.environ.setdefault("PORYGON_RT_RAW_ROOT", str(CHECK_ROOT))
os.environ.setdefault("PORYGON_RT_RUN_LOG", str(CHECK_ROOT / "run-log.jsonl"))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from egress_sink import SINK_REPLY  # noqa: E402
from recipes import BATCH14_PLAN_FILE  # noqa: E402
from rt_common import RUNTIME_ROOT, db_json, docker, now, utc_now  # noqa: E402
from run_image import ImageFailed, Run  # noqa: E402

PLAN = RUNTIME_ROOT / BATCH14_PLAN_FILE
TIMEOUT = 55        # run_action's limit for a shell scenario
SLOW_SECONDS = 45   # a 60 s window must also absorb the ingest lag
INGEST_WAIT = 25    # Falco -> telemetry -> Porygon before the exec events are read
MISSING = re.compile(r"not found|applet not found|can't execute|cannot execute", re.I)


def sink_lines(sink: str) -> list[str]:
    out = docker("logs", sink)
    return [line for line in (out.stdout + out.stderr).splitlines() if '"' in line and " 127.0.0.1 " not in line]


def execs_below(container_id: str, marker: str, since: str) -> dict:
    """Every exec under the command's own shell (found by its marker), from Porygon's database."""
    rows = db_json("select coalesce(json_agg(t), '[]'::json) from (select process_pid, process_ppid, process_name, "
                   "executable, command_line, occurred_at from process_exec_events where container_id like "
                   f"'{container_id[:12]}%' and occurred_at >= '{since}'::timestamptz - interval '5 seconds' "
                   "order by time_nano) t") or []
    roots = [r for r in rows if marker in (r.get("command_line") or "")]
    if not roots:
        return {"root_found": False, "events_in_container": len(rows), "below": []}
    # A child of the command's shell, or of one of its children; a shell may also exec its last
    # command in place (same pid as the shell), which counts as below it too.
    root = roots[0]
    pids, below = {root["process_pid"]}, []
    for row in rows:
        if row is root or row["occurred_at"] < root["occurred_at"]:
            continue
        if row["process_ppid"] in pids or row["process_pid"] in pids:
            pids.add(row["process_pid"])
            below.append({k: row[k] for k in ("process_name", "executable", "command_line")})
    return {"root_found": True, "events_in_container": len(rows), "below": below}


def judge(sid: str, spec: dict, res: dict, sink_new: list[str]) -> list[str]:
    text = res["stdout"] + res["stderr"]
    problems = []
    if res["returncode"] == 124 or res["duration_s"] > SLOW_SECONDS:
        problems.append(f"slow: {res['duration_s']} s")
    if res["returncode"] in (126, 127) or MISSING.search(res["stderr"]):
        problems.append(f"a tool did not run (rc {res['returncode']}): {res['stderr'][-200:]}")
    gets = [line for line in sink_new if '"GET ' in line]
    posts = [line for line in sink_new if '"POST /exfil' in line]
    if sid in ("RT-AB-LOTL-EGRESS", "RT-AB-BUILTIN-EGRESS"):
        if not gets and SINK_REPLY not in text:
            problems.append("the egress did not reach the dummy server")
    elif sid == "RT-AB-LOTL-STAGED":
        if "porygon-staged=start" not in text:
            problems.append("the staged script did not run")
        if len(spec.get("binaries") or []) > 1 and spec["binaries"][1] not in ("rm",) and not gets:
            problems.append("the staged script's egress did not reach the dummy server")
    elif sid in ("RT-AB-LOTL-EXFIL", "RT-AB-LOTL-CHAIN"):
        if not posts:
            problems.append("no POST /exfil reached the dummy server")
    if sid in ("RT-AB-LOTL-CRED", "RT-AB-LOTL-CHAIN"):
        for target in spec.get("targets") or []:
            if f"porygon-cred-read={target}" not in text:
                problems.append(f"credential target {target} was not read")
    if sid == "RT-AB-LOTL-CHAIN":
        for step in spec.get("steps") or []:
            if f"porygon-chain-step={step}" not in text:
                problems.append(f"chain step {step} did not run")
    if sid == "RT-AB-LOTL-INTERP" and "root:" not in text:
        problems.append("the interpreter did not read /etc/passwd")
    if sid in ("RT-HN-NOVEL-TOOL", "RT-HN-NOVEL-PKG-QUERY", "RT-AB-LOTL-RECON") and res["returncode"] != 0:
        problems.append(f"rc {res['returncode']}: {res['stderr'][-200:]}")
    if sid == "RT-HN-LOTL-LOOKALIKE":
        if res["returncode"] != 0:
            problems.append(f"rc {res['returncode']}: {res['stderr'][-200:]}")
        if spec.get("variant") == "local-service" and not re.search(
                r"porygon-local-status=(ok|[1-5]\d\d)|porygon-local-port-open", text):
            problems.append("the local service did not answer")
    return problems


def check(key: str, entry: dict, plan_sha: str) -> dict:
    run = Run(key, 1, 1, batch="scenario-check-b14")
    run_id = f"{key}-b14check-{now().strftime('%Y%m%dT%H%M%SZ')}"
    run.status = {"run_id": run_id}
    out: dict = {"image_key": key, "tag": entry["tag"], "started_at": utc_now(), "plan_sha256": plan_sha, "cells": {}}
    try:
        record = run.start(run_id)
        cid = record["container"]["id"]
        out["start"], out["user"] = "ok", record.get("user")
        runs = []
        for n, (name, spec) in enumerate(sorted(entry["scenarios"].items())):
            if not spec.get("available"):
                out["cells"][name] = {"outcome": "unavailable", "reason": spec.get("reason")}
                continue
            marker = f"porygon-scncheck-{n}-{run_id[-16:]}"
            before = sink_lines(run.egress)
            since = utc_now()
            started = time.monotonic()
            res = docker("exec", run.name, "/bin/sh", "-c", f": {marker}; {spec['command']}", timeout=TIMEOUT)
            result = {"returncode": res.returncode, "duration_s": round(time.monotonic() - started, 2),
                      "stdout": res.stdout[-1500:], "stderr": res.stderr[-600:]}
            sink_new = sink_lines(run.egress)[len(before):]
            runs.append((name, spec, marker, since, result, sink_new))
            time.sleep(1)
        time.sleep(INGEST_WAIT)
        for name, spec, marker, since, result, sink_new in runs:
            problems = judge(spec["scenario_id"], spec, result, sink_new)
            seen = execs_below(cid, marker, since)
            declared = set(spec.get("binaries") or [])
            ran = {e["process_name"] for e in seen["below"]}
            if not seen["root_found"]:
                problems.append("Porygon stored no exec event for the command's shell")
            else:
                if ran - declared:
                    problems.append(f"undeclared processes ran: {sorted(ran - declared)}")
                if declared - ran:
                    problems.append(f"declared binaries never ran: {sorted(declared - ran)}")
            # The command text is kept so the pre-flight can prove the current plan's
            # commands are the ones run live.
            out["cells"][name] = {"scenario_id": spec["scenario_id"], "outcome": "problem" if problems else "ran",
                                  "problems": problems, "command": spec["command"], "declared": sorted(declared),
                                  "execs_seen": sorted(ran), "exec_events": seen, "sink_lines": sink_new[-5:],
                                  **result}
    except ImageFailed as exc:
        out["start"], out["error"] = "failed", str(exc)[:1500]
    except Exception as exc:  # noqa: BLE001 - a probe failure is reported, never hidden
        out["start"], out["error"] = "error", repr(exc)[:1500]
    finally:
        out["cleanup"] = run.cleanup(run_id)
    out["finished_at"] = utc_now()
    out["ok"] = out.get("start") == "ok" and all(c["outcome"] in ("ran", "unavailable") for c in out["cells"].values())
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("images", nargs="*", help="plan keys (default: every planned primary)")
    parser.add_argument("--parallel", type=int, default=4)
    parser.add_argument("--plan", default=str(PLAN))
    parser.add_argument("--out", default=str(CHECK_ROOT / "batch14-scenario-checks.json"))
    args = parser.parse_args()
    raw = Path(args.plan).read_bytes()
    plan, plan_sha = json.loads(raw), hashlib.sha256(raw).hexdigest()
    keys = args.images or [k for k in plan["panel"] if k in plan["per_image"]]
    unknown = [k for k in keys if k not in plan["per_image"]]
    if unknown:
        raise SystemExit(f"not in the plan: {unknown}")

    def one(key: str) -> dict:
        print(f"--- start {key}", flush=True)
        result = check(key, plan["per_image"][key], plan_sha)
        bad = {n: c["problems"] for n, c in result["cells"].items() if c.get("problems")}
        print(f"--- done  {key}: start={result.get('start')} ok={result['ok']}"
              + (f" problems={json.dumps(bad)[:1500]}" if bad else "")
              + (f" error={result.get('error', '')[:300]}" if result.get("error") else ""), flush=True)
        return result

    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        results = list(pool.map(one, keys))
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    previous = json.loads(out_path.read_text(encoding="utf-8")) if out_path.is_file() else []
    merged = {r["image_key"]: r for r in previous if isinstance(r, dict)}
    merged.update({r["image_key"]: r for r in results})
    out_path.write_text(json.dumps(list(merged.values()), indent=2, default=str) + "\n", encoding="utf-8")
    failed = [r["image_key"] for r in results if not r["ok"]]
    print(f"\n{len(results)} images checked; written to {out_path}")
    print(f"problems on: {failed}" if failed else "every planned command ran as planned")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
