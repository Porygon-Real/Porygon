"""Batch 9 egress sink: a stand-in "outside" server the egress scenarios can actually reach.

Every egress scenario targets 203.0.113.1:80 (TEST-NET-3, RFC 5737). The monitored
container sits on an --internal Docker network with no route out, so in batches 1-8
each such connect failed at once with "Network is unreachable", and Falco's outbound
rule (falco/porygon_rules.yaml, "Porygon Container Outbound Connection") -- which keeps
only connects that succeed or are in progress -- recorded none of them.

For runs whose recipe sets "egress_sink", the run's internal network also holds a
small nginx container that answers any HTTP request with "porygon-egress-sink". The
monitored container is given, from outside, a route and an address-translation rule
in its own network namespace only:

    ip route replace 203.0.113.1/32 via <sink ip>
    nft: table ip porygon_egress, nat output hook: ip daddr 203.0.113.1 dnat to <sink ip>

The route makes the destination routable at all; the DNAT is needed as well because
Docker drops any packet on an internal network whose destination lies outside the
network's subnet (measured: route alone -> "Connection timed out"). The application
still connects to 203.0.113.1 -- that is the address in its connect() call, in its
socket, and in what Falco records -- while the packets go to the sink. The scenario
commands are therefore byte-identical to batches 1-8. Nothing can leave the machine:
the rewritten packets stay on the internal bridge, and every other destination is as
unreachable as before (10.255.255.1, used by RT-AB-NC-CONNECT, is deliberately left
unreachable, as that scenario's name says).

The rules are applied by a short-lived helper container that joins the monitored
container's network namespace (--net container:<name>) with CAP_NET_ADMIN; nothing
runs inside the monitored container. A docker restart gives the container a new
network namespace, so the rules are re-applied after every restart and each
application is recorded. The sink and the helper carry Porygon's own
com.porygon.protected=true label, which every rule in falco/porygon_rules.yaml
excludes, so their processes never enter Porygon's data; the helper image is also a
monitored image of batch 1 (hashicorp/consul:latest, the only local image that ships
nft), and the label keeps its exec events out of that image's records.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from rt_common import RELAY_IMAGE, docker, sh, utc_now

EGRESS_TARGET = "203.0.113.1"
EGRESS_PORT = 80
SINK_IMAGE = RELAY_IMAGE              # nginx, already required for the relay
NETNS_HELPER_IMAGE = "hashicorp/consul:latest"  # alpine userland with busybox ip and nft
PROTECTED_LABEL = "com.porygon.protected=true"
SINK_REPLY = "porygon-egress-sink"

SINK_CONF = ("worker_processes 1;\npid /tmp/nginx.pid;\nerror_log /dev/stderr warn;\nevents {}\nhttp {\n"
             "  log_format sink '$time_iso8601 $remote_addr \"$request\" $status $body_bytes_sent \"$http_user_agent\"';\n"
             "  access_log /dev/stdout sink;\n"
             f"  server {{\n    listen {EGRESS_PORT} default_server;\n"
             f"    location / {{ default_type text/plain; return 200 \"{SINK_REPLY}\\n\"; }}\n  }}\n}}\n")


def image_id(tag: str) -> str | None:
    out = docker("image", "inspect", "--format", "{{.Id}}", tag)
    return out.stdout.strip() if out.returncode == 0 else None


def start_sink(name: str, network: str, run_label: str, run_dir: Path) -> dict[str, Any]:
    """Start the sink on the run's network and wait until it answers. Returns its record."""
    run_dir.mkdir(parents=True, exist_ok=True)
    conf = run_dir / "egress-sink-nginx.conf"
    conf.write_text(SINK_CONF, encoding="utf-8")
    args = ["run", "-d", "--name", name, "--label", run_label, "--label", PROTECTED_LABEL, "--network", network,
            "--memory", "64m", "--pids-limit", "64", "-v", f"{conf}:/etc/nginx/nginx.conf:ro", SINK_IMAGE]
    res = docker(*args)
    if res.returncode != 0:
        raise RuntimeError(f"egress sink start failed: {res.stderr.strip()}")
    ip = docker("inspect", "--format", f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}',
                name).stdout.strip()
    deadline = time.monotonic() + 30
    while True:
        probe = docker("exec", name, "wget", "-q", "-O-", f"http://127.0.0.1:{EGRESS_PORT}/")
        if SINK_REPLY in probe.stdout:
            break
        if time.monotonic() > deadline:
            raise RuntimeError(f"egress sink did not answer: {probe.stderr.strip()[:300]}")
        time.sleep(1)
    return {"name": name, "image": SINK_IMAGE, "image_id": image_id(SINK_IMAGE), "ip": ip, "args": args,
            "target": f"{EGRESS_TARGET}:{EGRESS_PORT}", "reply": SINK_REPLY, "started_at": utc_now(),
            "helper_image": NETNS_HELPER_IMAGE, "helper_image_id": image_id(NETNS_HELPER_IMAGE)}


def redirect_rules(sink_ip: str) -> str:
    return ("table ip porygon_egress {}\ndelete table ip porygon_egress\n"
            "table ip porygon_egress {\n  chain output {\n    type nat hook output priority -100; policy accept;\n"
            f"    ip daddr {EGRESS_TARGET} dnat to {sink_ip}\n  }}\n}}\n")


def apply_redirect(container: str, sink_ip: str, run_label: str) -> dict[str, Any]:
    """Point 203.0.113.1 at the sink inside the container's network namespace; record and verify it."""
    script = (f"ip route replace {EGRESS_TARGET}/32 via {sink_ip} && nft -f - && "
              "ip route show && nft list table ip porygon_egress")
    argv = ["docker", "run", "-i", "--rm", "--label", run_label, "--label", PROTECTED_LABEL,
            "--net", f"container:{container}", "--cap-add", "NET_ADMIN", "--user", "0",
            "--entrypoint", "sh", NETNS_HELPER_IMAGE, "-c", script]
    started = time.monotonic()
    res = sh(argv, timeout=60, input_text=redirect_rules(sink_ip))
    verified = (res.returncode == 0 and f"{EGRESS_TARGET} via {sink_ip}" in res.stdout
                and f"dnat to {sink_ip}" in res.stdout)
    return {"at": utc_now(), "container": container, "sink_ip": sink_ip, "argv": argv, "rules": redirect_rules(sink_ip),
            "returncode": res.returncode, "verified": verified, "duration_s": round(time.monotonic() - started, 2),
            "stdout_tail": res.stdout[-600:], "stderr_tail": res.stderr[-400:]}


def save_sink_log(name: str, run_dir: Path) -> dict[str, Any]:
    """Copy the sink's access log (one line per request that reached it) into the run folder."""
    res = docker("logs", name, timeout=60)
    if res.returncode != 0:
        return {"saved": False, "error": res.stderr.strip()[:300]}
    lines = [line for line in res.stdout.splitlines() if '"' in line]
    path = run_dir / "egress-sink.log"
    with path.open("a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(line + "\n")
    return {"saved": True, "file": path.name, "requests": len(lines), "at": utc_now()}
