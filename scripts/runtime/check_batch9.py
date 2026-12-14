#!/usr/bin/env python3
"""Check the two batch 9 additions on throwaway containers, before any collection.

For each batch 9 key given, starts the image exactly as run_image.py does (internal
network, optional sidecar, egress sink, healthcheck, relay, egress redirect), then:

  1. workload: runs the image's workload profile for --seconds and records, per named
     operation, successes, errors and HTTP status codes, plus how many lines the
     application itself logged meanwhile (evidence the traffic reached it);
  2. egress: runs RT-AB-EGRESS (the batch 1-8 script) and every egress command the
     batch 8 scenario plan holds for the image, the same way run_action does
     (/bin/sh -c, default user), and checks each one got the sink's reply;
  3. restart: docker restart through Run.restart (which re-applies the redirect) and
     runs RT-AB-EGRESS again, since every restart gives the container a new network
     namespace;
  4. Falco: reads Falco's own log for connect events from the container and reports
     those naming 203.0.113.1, and the sink's access log.

Nothing touches datasets/ or the backend API: container files, the report and the run
log go under artifacts/runtime-recipe-checks/batch9/ (git-ignored). Containers carry
the label porygon.runtime=recipecheck-b9-<id> and are removed afterwards.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_ROOT = ROOT / "artifacts" / "runtime-recipe-checks" / "batch9"
os.environ.setdefault("PORYGON_RT_RAW_ROOT", str(CHECK_ROOT))
os.environ.setdefault("PORYGON_RT_RUN_LOG", str(CHECK_ROOT / "run-log.jsonl"))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from drivers import make_driver  # noqa: E402
from egress_sink import EGRESS_TARGET, SINK_REPLY  # noqa: E402
from recipes import BATCH9_ORDER, RECIPES  # noqa: E402
from rt_common import docker, now, read_json, utc_now, write_json  # noqa: E402
from run_image import ImageFailed, Run  # noqa: E402
from scenarios import SHELL_SCRIPTS  # noqa: E402

EGRESS_PLAN_SCENARIOS = ("RT-AB-LOTL-EGRESS", "RT-AB-BUILTIN-EGRESS")


def egress_commands(key: str) -> dict[str, str]:
    cmds = {"RT-AB-EGRESS": SHELL_SCRIPTS["RT-AB-EGRESS"]}
    plan = read_json(ROOT / "datasets" / "runtime" / RECIPES[key]["scenario_plan"], {}) or {}
    cell = ((plan.get("per_image") or {}).get(RECIPES[key]["reuses"]) or {}).get("scenarios") or {}
    for sid in EGRESS_PLAN_SCENARIOS:
        if (cell.get(sid) or {}).get("available"):
            cmds[sid] = cell[sid]["command"]
    return cmds


def sink_requests(sink: str) -> int:
    """Requests the dummy server logged from anything but its own readiness probe (127.0.0.1)."""
    out = docker("logs", sink)
    return sum(1 for line in (out.stdout + out.stderr).splitlines() if '"' in line and " 127.0.0.1 " not in line)


def run_egress(container: str, label: str, command: str, sink: str) -> dict:
    """reached_sink: the reply came back, or (for commands that print nothing on success, such as
    node's http.get) the dummy server logged a new request while the command ran."""
    before = sink_requests(sink)
    started = time.monotonic()
    res = docker("exec", container, "/bin/sh", "-c", command, timeout=55)
    text = res.stdout + res.stderr
    logged = sink_requests(sink) - before
    reply = SINK_REPLY in text or "HTTP/1.1 200" in text or "HTTP/1.0 200" in text
    return {"label": label, "returncode": res.returncode, "duration_s": round(time.monotonic() - started, 2),
            "reached_sink": reply or logged > 0, "reply_seen": reply, "sink_requests_logged": logged,
            "stdout_tail": res.stdout[-300:], "stderr_tail": res.stderr[-300:]}


def falco_connects(container_id: str, since: str) -> list[str]:
    out = subprocess.run(["docker", "compose", "logs", "--no-log-prefix", "--since", since, "falco"],
                         cwd=ROOT, capture_output=True, text=True, timeout=120).stdout
    rows = []
    for line in out.splitlines():
        if "evt_type=connect" in line and f"container_id={container_id[:12]}" in line:
            try:
                rows.append(json.loads(line)["output"])
            except (json.JSONDecodeError, KeyError):
                rows.append(line)
    return rows


def check(key: str, seconds: int) -> dict:
    run = Run(key, learn_minutes=0, windows=0, batch="recipecheck-b9")
    run_id = f"{key}-{now().strftime('%Y%m%dT%H%M%SZ')}"
    run.status = {"run_id": run_id}
    report: dict = {"key": key, "tag": run.recipe["tag"], "workload_profile": run.recipe.get("workload"),
                    "run_id": run_id, "started_at": utc_now()}
    since = utc_now()
    try:
        record = run.start(run_id)
        report["egress_sink"] = record.get("egress_sink")
        cid = record["container"]["id"]
        logs_before = len(docker("logs", run.name).stdout.splitlines()) + len(docker("logs", run.name).stderr.splitlines())
        driver = make_driver(run.recipe, run.port, seed=1)
        driver.start()
        time.sleep(seconds)
        driver.stop()
        report["workload"] = driver.summary()
        report["app_log_lines_during_workload"] = (len(docker("logs", run.name).stdout.splitlines())
                                                   + len(docker("logs", run.name).stderr.splitlines()) - logs_before)
        report["egress"] = [run_egress(run.name, sid, cmd, run.egress) for sid, cmd in egress_commands(key).items()]
        report["restart"] = run.restart()
        report["egress_after_restart"] = run_egress(run.name, "RT-AB-EGRESS", SHELL_SCRIPTS["RT-AB-EGRESS"],
                                                   run.egress)
        time.sleep(8)  # Falco -> docker log
        rows = falco_connects(cid, since)
        report["falco_connects"] = {"total": len(rows), "to_egress_target": [r for r in rows if EGRESS_TARGET in r]}
        from egress_sink import save_sink_log
        report["sink_log"] = save_sink_log(run.egress, run.dir)
        report["sink_log_lines"] = (run.dir / "egress-sink.log").read_text(encoding="utf-8").splitlines()[-10:]
    except ImageFailed as exc:
        report["error"] = str(exc)[:1500]
    finally:
        report["cleanup"] = run.cleanup(run_id)
        report["finished_at"] = utc_now()
    return report


def verdict(r: dict) -> str:
    if r.get("error"):
        return "FAILED-TO-START"
    w = r["workload"]
    egress_ok = all(e["reached_sink"] for e in r["egress"]) and r["egress_after_restart"]["reached_sink"]
    redirect_ok = (r["restart"].get("egress_redirect") or {}).get("verified")
    falco_ok = len(r["falco_connects"]["to_egress_target"]) >= len(r["egress"]) + 1
    parts = [f"workload ok={w['ok']} err={w['error']}", f"egress={'ok' if egress_ok else 'FAIL'}",
             f"redirect-after-restart={'ok' if redirect_ok else 'FAIL'}",
             f"falco-connects-to-target={len(r['falco_connects']['to_egress_target'])}{'' if falco_ok else ' (LOW)'}"]
    return "; ".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("keys", nargs="+", choices=BATCH9_ORDER)
    parser.add_argument("--seconds", type=int, default=60, help="how long to run the workload")
    args = parser.parse_args()
    CHECK_ROOT.mkdir(parents=True, exist_ok=True)
    results = {}
    for key in args.keys:
        results[key] = check(key, args.seconds)
        write_json(CHECK_ROOT / f"{key}-check.json", results[key])
        print(f"{key}: {verdict(results[key])}", flush=True)
    return 0 if all(not r.get("error") for r in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
