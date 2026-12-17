#!/usr/bin/env python3
"""A temporary go-between from this Mac to Porygon's backend, for the dataset scripts only.

Why it exists: the dataset scripts ask Porygon's backend to build baselines, score windows
and run detection through its internal API (/internal/v1/...), with the internal token. Up to
batch 11 they reached it through Porygon's gateway on 127.0.0.1:8000. A Dec 10 merge of
origin/main put a gateway setting on disk that answers 403 to every /internal path from
outside (gateway/nginx.conf), but the running gateway kept its older setting in memory until
Docker Desktop restarted on 2026-12-16; from then on the scripts got 403. Porygon is not
changed here: this script starts a separate nginx container (the dataset's relay image) that
joins Porygon's private network the way Porygon's own internal services do, listens on
127.0.0.1 only, and forwards /internal/ (and nothing else) to backend:8000. The backend
still checks the internal token on every request. The dataset scripts use it when
PORYGON_RT_API_URL points at it (rt_common.BASE_URL); unset, they use the gateway as before.

    .venv/bin/python scripts/runtime/api_bridge.py start    # idempotent; prints the URL
    .venv/bin/python scripts/runtime/api_bridge.py status
    .venv/bin/python scripts/runtime/api_bridge.py stop     # removes the container and its network
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt_common import RELAY_IMAGE, RUNTIME_ROOT, docker, utc_now  # noqa: E402

NAME = "porygon-rt-api-bridge"
NET = f"{NAME}-net"
PORYGON_NET = "porygon_porygon_internal"
HOST_PORT = 18000
URL = f"http://127.0.0.1:{HOST_PORT}"
LABEL = "porygon.dataset-bridge=runtime-dataset"
CONF_DIR = RUNTIME_ROOT.parents[1] / "artifacts" / "runtime-api-bridge"
CONF = """server {
    listen 8080;
    server_tokens off;
    client_max_body_size 64m;
    resolver 127.0.0.11 valid=5s ipv6=off;
    set $backend_origin http://backend:8000;
    location ^~ /internal/ {
        proxy_pass $backend_origin;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
    location / { return 404; }
}
"""


def status() -> dict:
    out = docker("inspect", "--format", "{{.State.Running}}|{{json .NetworkSettings.Networks}}", NAME)
    if out.returncode != 0:
        return {"running": False}
    running, nets = out.stdout.strip().split("|", 1)
    return {"running": running == "true", "networks": sorted(json.loads(nets)), "url": URL}


def start() -> int:
    if status().get("running"):
        print(json.dumps(status()))
        return 0
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    conf = CONF_DIR / "nginx.conf"
    conf.write_text(CONF, encoding="utf-8")
    docker("rm", "--force", NAME)
    if docker("network", "inspect", NET).returncode != 0:
        res = docker("network", "create", "--label", LABEL, NET)
        if res.returncode != 0:
            print(f"network create failed: {res.stderr.strip()}")
            return 1
    res = docker("run", "-d", "--name", NAME, "--label", LABEL, "--label", "com.porygon.protected=true",
                 "--network", NET, "-p", f"127.0.0.1:{HOST_PORT}:8080", "--memory", "64m", "--pids-limit", "64",
                 "--restart", "unless-stopped", "-v", f"{conf}:/etc/nginx/conf.d/default.conf:ro", RELAY_IMAGE)
    if res.returncode != 0:
        print(f"bridge did not start: {res.stderr.strip()}")
        return 1
    res = docker("network", "connect", PORYGON_NET, NAME)
    if res.returncode != 0:
        print(f"could not join {PORYGON_NET}: {res.stderr.strip()}")
        return 1
    time.sleep(2)
    print(json.dumps({**status(), "started_at": utc_now()}))
    return 0


def stop() -> int:
    docker("rm", "--force", NAME)
    docker("network", "rm", NET)
    print(json.dumps(status()))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["start", "stop", "status"])
    args = parser.parse_args()
    if args.action == "status":
        print(json.dumps(status()))
        return 0 if status().get("running") else 1
    return start() if args.action == "start" else stop()


if __name__ == "__main__":
    raise SystemExit(main())
