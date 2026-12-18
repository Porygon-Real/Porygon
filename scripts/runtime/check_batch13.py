#!/usr/bin/env python3
"""Check every batch 13 image on a throwaway container, before any collection.

Batch 13's images are new to the dataset, so this check covers both what
check_recipe.py proved for the batch 1-7 images (the recipe starts and gets healthy,
the admin and log commands of the hard negatives work, /bin/sh exists for the abnormal
actions, the root exec works, a restart comes back) and what check_batch9.py proved for
batch 9's two additions. For each key given, it starts the image exactly as
run_image.py does (internal network, optional sidecar, egress sink, healthcheck, relay,
egress redirect), then:

  1. workload: runs the image's workload profile for --seconds and records, per named
     operation, successes, errors and HTTP status codes, plus how many lines the
     application itself logged meanwhile (evidence the traffic reached it);
  2. scenario prerequisites: the tool inventory, RT-HN-ADMIN's command, RT-HN-LOGS,
     the maintenance shell, and a root exec;
  3. egress: runs RT-AB-EGRESS (the batch 1-7 script, the only egress scenario in the
     standard schedule) the way run_action does (/bin/sh -c, default user) and checks
     it got the sink's reply;
  4. restart: docker restart through Run.restart (which re-applies the redirect), the
     batch 1-8 ping through the relay, and RT-AB-EGRESS again, since every restart
     gives the container a new network namespace;
  5. Falco: reads Falco's own log for connect events from the container and reports
     those naming 203.0.113.1, and the sink's access log;
  6. planner inventory (batch 13's stronger, per-image scenarios): which candidate tools
     the running image ships on the default user's PATH (and what each resolves to, so a
     busybox applet is visible), whether perl has IO::Socket::INET, which candidate secret
     and config files the default user can read, whether /tmp is writable, and whether
     bash's /dev/tcp reaches the dummy server. plan_scenarios_batch13.py reads this
     instead of assuming a tool or a file is there.

Nothing touches datasets/ or the backend API: container files, the report and the run
log go under artifacts/runtime-recipe-checks/batch13/ (git-ignored). Containers carry
the label porygon.runtime=recipecheck-b13-<id> and are removed afterwards.

    .venv/bin/python scripts/runtime/check_batch13.py mosquitto-1.5 emqx-4.3 --seconds 45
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
CHECK_ROOT = ROOT / "artifacts" / "runtime-recipe-checks" / "batch13"
os.environ.setdefault("PORYGON_RT_RAW_ROOT", str(CHECK_ROOT))
os.environ.setdefault("PORYGON_RT_RUN_LOG", str(CHECK_ROOT / "run-log.jsonl"))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from drivers import make_driver, ping  # noqa: E402
from egress_sink import EGRESS_TARGET, SINK_REPLY, save_sink_log  # noqa: E402
from recipes import BATCH13_ORDER, BATCH13_RESERVES, RECIPES  # noqa: E402
from rt_common import docker, now, utc_now, write_json  # noqa: E402
from run_image import ImageFailed, Run  # noqa: E402
from scenarios import SHELL_SCRIPTS, _exec  # noqa: E402

TOOLS = "sh bash curl wget nc perl ps id cat python3 uname chmod cp sleep apt-get apk microdnf"
# Every tool plan_scenarios_batch13.py may choose (LOTL net tools and interpreters, recon and
# reader helpers, novel-tool hard negatives, package tools), probed on the running container.
PLANNER_TOOLS = ("sh bash dash ash busybox curl wget node php python3 python ruby perl id cat head find sleep rm "
                 "ps uname ls df vmstat free top hostname du stat env whoami date uptime nproc lsblk mount "
                 "dpkg apk rpm")
# Files a credential-harvesting step may read: the main process's environment (where these
# recipes put database passwords) and each family's own config or secret files. Only files the
# default exec user can read are ever planned; their contents are never printed.
SECRET_CANDIDATES = [
    "/proc/1/environ", "/var/www/html/wp-config.php", "/opt/drupal/web/sites/default/settings.php",
    "/var/www/html/sites/default/settings.php", "/data/gitea/conf/app.ini", "/var/lib/gitea/custom/conf/app.ini",
    "/etc/gitea/app.ini", "/etc/grafana/grafana.ini", "/var/lib/grafana/grafana.db", "/opt/couchdb/etc/local.ini",
    "/opt/couchdb/etc/local.d/docker.ini", "/var/lib/rabbitmq/.erlang.cookie", "/etc/rabbitmq/rabbitmq.conf",
    "/opt/emqx/etc/emqx.conf", "/opt/emqx/data/configs/cluster.hocon", "/etc/kong/kong.conf.default",
    "/mosquitto/config/mosquitto.conf", "/etc/caddy/Caddyfile", "/var/solr/data/solr.xml",
    "/consul/config", "/etc/mysql/my.cnf", "/etc/my.cnf", "/var/lib/postgresql/data/pg_hba.conf",
    "/home/postgres/pgdata/data/pg_hba.conf", "/data/db/WiredTiger", "/juice-shop/config/default.yml",
    "/etc/nginx/nginx.conf", "/usr/local/apache2/conf/httpd.conf", "/etc/shadow",
]


def sink_requests(sink: str) -> int:
    """Requests the dummy server logged from anything but its own readiness probe (127.0.0.1)."""
    out = docker("logs", sink)
    return sum(1 for line in (out.stdout + out.stderr).splitlines() if '"' in line and " 127.0.0.1 " not in line)


def run_egress(container: str, command: str, sink: str) -> dict:
    """reached_sink: the reply came back, or the dummy server logged a new request while it ran."""
    before = sink_requests(sink)
    started = time.monotonic()
    res = docker("exec", container, "/bin/sh", "-c", command, timeout=55)
    text = res.stdout + res.stderr
    logged = sink_requests(sink) - before
    reply = SINK_REPLY in text or "HTTP/1.1 200" in text or "HTTP/1.0 200" in text
    via = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("porygon-egress-via=")), None)
    return {"label": "RT-AB-EGRESS", "via": via, "returncode": res.returncode,
            "duration_s": round(time.monotonic() - started, 2), "reached_sink": reply or logged > 0,
            "reply_seen": reply, "sink_requests_logged": logged,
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


def probe_script() -> str:
    """One shell pass listing tools, readable candidate files, /tmp and the user (no file content is read).

    A file counts as readable only if the shell can really open it: permission bits are not enough
    for /proc/1/environ, which root cannot open once the image's entrypoint has switched PID 1 to
    another user (Docker drops CAP_SYS_PTRACE; found on mariadb:10.9 and redis:7.2)."""
    return (f'for t in {PLANNER_TOOLS}; do p=$(command -v "$t") || p=-; r=-; '
            '[ "$p" != - ] && { r=$(readlink -f "$p" 2>/dev/null || echo "$p"); }; '
            'printf "tool %s %s %s\\n" "$t" "$p" "$r"; done; '
            'if command -v perl >/dev/null 2>&1; then perl -MIO::Socket::INET -e 1 2>/dev/null '
            '&& echo "perlmod yes" || echo "perlmod no"; fi; '
            'for f in ' + " ".join(SECRET_CANDIDATES) + '; do '
            '[ -e "$f" ] || continue; if [ -d "$f" ]; then echo "file directory $f"; '
            'elif (: < "$f") 2>/dev/null; then echo "file readable $f"; else echo "file denied $f"; fi; done; '
            't=/tmp/.porygon-check-$$; if (: > "$t") 2>/dev/null; then echo "tmp writable"; '
            'rm -f "$t" 2>/dev/null || : > "$t"; else echo "tmp denied"; fi; '
            'echo "user $(id -u 2>/dev/null || echo unknown)"')


def planner_inventory(container: str, sink: str) -> dict:
    """What the running image offers the batch 13 planner, as the default exec user sees it."""
    tools, files, extra = {}, {}, {}
    out = docker("exec", container, "/bin/sh", "-c", probe_script(), timeout=50)
    for line in out.stdout.splitlines():
        parts = line.split()
        if parts[:1] == ["tool"] and len(parts) == 4:
            tools[parts[1]] = None if parts[2] == "-" else {"path": parts[2], "real": parts[3]}
        elif parts[:1] == ["file"] and len(parts) == 3:
            files[parts[2]] = parts[1]
        elif parts[:1] in (["perlmod"], ["tmp"], ["user"]) and len(parts) == 2:
            extra[parts[0]] = parts[1]
    devtcp = None
    if tools.get("bash"):
        before = sink_requests(sink)
        res = docker("exec", container, "bash", "-c",
                     f"exec 3<>/dev/tcp/{EGRESS_TARGET}/80 && printf 'GET /devtcp-check HTTP/1.0\r\n\r\n' >&3 "
                     "&& IFS= read -r line <&3 && echo \"$line\"", timeout=30)
        devtcp = {"returncode": res.returncode, "first_line": res.stdout.strip()[:80],
                  "sink_logged": sink_requests(sink) - before}
    return {"returncode": out.returncode, "stderr_tail": out.stderr[-300:],
            "present": sorted(t for t, v in tools.items() if v), "tools": tools, "files": files,
            "readable_files": [f for f in SECRET_CANDIDATES if files.get(f) == "readable"],
            "perl_io_socket_inet": {"yes": True, "no": False}.get(extra.get("perlmod")),
            "tmp_writable": extra.get("tmp") == "writable", "uid": extra.get("user"), "bash_devtcp": devtcp}


def log_lines(name: str) -> int:
    res = docker("logs", name)
    return len(res.stdout.splitlines()) + len(res.stderr.splitlines())


def check(key: str, seconds: int) -> dict:
    recipe = RECIPES[key]
    run = Run(key, learn_minutes=0, windows=0, batch="recipecheck-b13")
    run_id = f"{key}-{now().strftime('%Y%m%dT%H%M%SZ')}"
    run.status = {"run_id": run_id}
    report: dict = {"key": key, "tag": recipe["tag"], "workload_profile": recipe.get("workload"),
                    "run_id": run_id, "started_at": utc_now()}
    since = utc_now()
    try:
        record = run.start(run_id)
        report["user"] = record.get("user")
        report["image_id"] = record.get("image_id")
        report["egress_sink"] = record.get("egress_sink")
        cid = record["container"]["id"]
        before = log_lines(run.name)
        driver = make_driver(recipe, run.port, seed=1)
        driver.start()
        time.sleep(seconds)
        driver.stop()
        report["workload"] = driver.summary()
        report["app_log_lines_during_workload"] = log_lines(run.name) - before

        inventory = _exec(run.name, ["/bin/sh", "-c",
                                     f'for t in {TOOLS}; do printf "%s=%s\\n" "$t" "$(command -v $t || echo -)"; done'])
        report["sh_available"] = inventory["returncode"] == 0
        report["tools"] = dict(line.split("=", 1) for line in inventory["stdout_tail"].splitlines() if "=" in line)
        admin = _exec(run.name, recipe["admin"], user=recipe.get("admin_user"))
        report["admin"] = {"argv": recipe["admin"], "returncode": admin["returncode"],
                           "stdout_tail": admin["stdout_tail"][-200:], "stderr_tail": admin["stderr_tail"][-300:]}
        logs = docker("logs", "--tail", "5", run.name)
        report["log"] = {"mode": recipe.get("log"), "returncode": logs.returncode}
        report["maint_shell_returncode"] = _exec(run.name, ["/bin/sh", "-c", SHELL_SCRIPTS["RT-HN-MAINT-SHELL"]])[
            "returncode"]
        report["root_exec_returncode"] = _exec(run.name, ["/bin/sh", "-c", "id"], user="0")["returncode"]

        report["egress"] = [run_egress(run.name, SHELL_SCRIPTS["RT-AB-EGRESS"], run.egress)]
        report["restart"] = run.restart()
        report["driver_ping_after_restart"] = ping(recipe, run.port)
        report["egress_after_restart"] = run_egress(run.name, SHELL_SCRIPTS["RT-AB-EGRESS"], run.egress)
        time.sleep(8)  # Falco -> docker log
        rows = falco_connects(cid, since)
        report["falco_connects"] = {"total": len(rows), "to_egress_target": [r for r in rows if EGRESS_TARGET in r]}
        report["planner_inventory"] = planner_inventory(run.name, run.egress)
        report["sink_log"] = save_sink_log(run.egress, run.dir)
        report["sink_log_lines"] = (run.dir / "egress-sink.log").read_text(encoding="utf-8").splitlines()[-10:]
    except ImageFailed as exc:
        report["error"] = str(exc)[:1500]
    except Exception as exc:  # noqa: BLE001 - a probe failure is reported, never hidden
        report["error"] = repr(exc)[:1500]
    finally:
        report["cleanup"] = run.cleanup(run_id)
        report["finished_at"] = utc_now()
    judge(report)
    return report


def judge(report: dict) -> None:
    report["problems"] = problems(report)
    report["notes"] = notes(report)
    report["ok"] = not report["problems"]


def notes(r: dict) -> list[str]:
    """Facts about the image that the data will show but that do not stop it running the schedule.

    RT-HN-MAINT-SHELL runs "id; uname -a; ps" and exits 127 on an image without ps, exactly
    as it did on such images in batches 1-7; the window still runs and is recorded.
    """
    out = []
    if r.get("maint_shell_returncode") not in (None, 0):
        out.append(f"maintenance shell exited {r['maint_shell_returncode']} (ps: {(r.get('tools') or {}).get('ps')})")
    return out


def problems(r: dict) -> list[str]:
    if r.get("error"):
        first_line = " ".join(r["error"].split())[:160]
        if r.get("diagnosis"):
            return [f"did not start ({r['diagnosis']}); start error: {first_line}"]
        return [f"did not start: {first_line}"]
    out = []
    w = r.get("workload") or {}
    if not w.get("ok"):
        out.append("the workload got no successful reply")
    elif w.get("error", 0) > max(2, 0.05 * w["ok"]):
        out.append(f"the workload had {w['error']} errors against {w['ok']} successes")
    if not r.get("sh_available"):
        out.append("/bin/sh is not available, so the abnormal actions cannot run")
    if (r.get("admin") or {}).get("returncode") != 0:
        out.append(f"admin command failed: {json.dumps(r.get('admin'))[:300]}")
    if (r.get("log") or {}).get("returncode") != 0:
        out.append("docker logs failed")
    if r.get("root_exec_returncode") != 0:
        out.append(f"root exec exited {r.get('root_exec_returncode')}")
    if (r.get("restart") or {}).get("error"):
        out.append(f"restart problem: {r['restart']['error'][:300]}")
    if not r.get("driver_ping_after_restart"):
        out.append("the service did not answer through the relay after a restart")
    if not all(e["reached_sink"] for e in r.get("egress") or []) or not (r.get("egress_after_restart") or {}).get(
            "reached_sink"):
        out.append("RT-AB-EGRESS did not reach the dummy server")
    if not ((r.get("restart") or {}).get("egress_redirect") or {}).get("verified"):
        out.append("the egress redirect was not verified after a restart")
    if not (r.get("falco_connects") or {}).get("to_egress_target"):
        out.append(f"Falco logged no connect to {EGRESS_TARGET}")
    return out


def verdict(r: dict) -> str:
    if r.get("error"):
        return "FAILED-TO-START " + r["error"][:200]
    w = r["workload"]
    return (f"workload ok={w['ok']} err={w['error']}; egress via {r['egress'][0]['via']}; "
            f"falco-connects-to-target={len(r['falco_connects']['to_egress_target'])}; "
            + ("PASS" if r["ok"] else "PROBLEMS: " + " | ".join(r["problems"]))
            + (f" (notes: {' | '.join(r['notes'])})" if r.get("notes") else ""))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("keys", nargs="+", choices=BATCH13_ORDER + BATCH13_RESERVES)
    parser.add_argument("--seconds", type=int, default=45, help="how long to run the workload")
    parser.add_argument("--parallel", type=int, default=1, help="images checked at the same time")
    parser.add_argument("--rejudge", action="store_true",
                        help="re-apply the current pass/fail rules to the saved reports; runs no container")
    args = parser.parse_args()
    CHECK_ROOT.mkdir(parents=True, exist_ok=True)
    if args.rejudge:
        for key in args.keys:
            path = CHECK_ROOT / f"{key}-check.json"
            report = json.loads(path.read_text(encoding="utf-8"))
            judge(report)
            write_json(path, report)
            print(f"{key}: {verdict(report)}", flush=True)
        return 0
    results = {}

    def one(key: str) -> None:
        results[key] = check(key, args.seconds)
        write_json(CHECK_ROOT / f"{key}-check.json", results[key])
        print(f"{key}: {verdict(results[key])}", flush=True)

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
        list(pool.map(one, args.keys))
    return 0 if all(r["ok"] for r in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
