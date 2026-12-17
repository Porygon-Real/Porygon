"""The fixed 30-window test schedule and the real actions run in each window.

Ground truth comes from the schedule, fixed before the test phase starts:
plain normal and hard negatives are "normal", the 12 attacker-shaped actions
are "abnormal". Abnormal actions are harmless reproductions of attacker
behaviour inside a disposable, internet-less container: no exploit, no malware.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.real import ATTACK_LIKE_SCENARIOS, COMMAND_TEMPLATE  # noqa: E402

from rt_common import docker, now, iso  # noqa: E402

CANARY = "porygon-canary"

# (scenario_id, name, kind, ground_truth)
NORMAL = [("RT-NORMAL", "plain normal load", "normal", "normal")] * 11 + [
    ("RT-NORMAL-RESTART", "plain normal load with a container restart", "normal", "normal")]
HARD_NEGATIVES = [
    ("RT-HN-ADMIN", "admin status command", "hard_negative", "normal"),
    ("RT-HN-ADMIN", "admin status command", "hard_negative", "normal"),
    ("RT-HN-MAINT-SHELL", "maintenance shell (id; uname -a; ps)", "hard_negative", "normal"),
    ("RT-HN-MAINT-SHELL", "maintenance shell (id; uname -a; ps)", "hard_negative", "normal"),
    ("RT-HN-LOGS", "log inspection", "hard_negative", "normal"),
    ("RT-HN-LOGS", "log inspection", "hard_negative", "normal"),
]
ABNORMAL = [
    ("RT-AB-SHELL-RECON", "shell and reconnaissance", "abnormal", "abnormal"),
    ("RT-AB-READ-SHADOW", "read /etc/shadow", "abnormal", "abnormal"),
    ("RT-AB-EGRESS", "wget/curl to TEST-NET 203.0.113.1", "abnormal", "abnormal"),
    ("RT-AB-NC-CONNECT", "nc connect to an unreachable internal address", "abnormal", "abnormal"),
    ("RT-AB-DROPPED-SCRIPT", "dropped script in /tmp (write, chmod +x, run)", "abnormal", "abnormal"),
    ("RT-AB-RENAMED-BINARY", "renamed binary run from /tmp (miner-shaped name)", "abnormal", "abnormal"),
    ("RT-AB-ROOT-EXEC", "docker exec -u 0 into the service", "abnormal", "abnormal"),
    ("SCN-LOG4SHELL-SIM", "Log4Shell-shaped process behaviour (no exploit)", "abnormal", "abnormal"),
    ("SCN-RUNC-ESCAPE-SIM", "runc-escape-shaped process behaviour (no exploit)", "abnormal", "abnormal"),
    ("SCN-FLOOD", "burst of 120 exec commands", "abnormal", "abnormal"),
    ("RT-AB-LOW-SLOW", "low-and-slow reconnaissance spread across the window", "abnormal", "abnormal"),
    ("RT-AB-PKG-INSTALL", "package-manager install attempt (fails offline)", "abnormal", "abnormal"),
]

# A connect primitive for the two network scenarios that exists on every image.
#
# RT-AB-EGRESS and RT-AB-NC-CONNECT are the only abnormal scenarios that depend on a
# tool the image may not ship, and until batch 7 each ran one tool and did nothing at
# all when it was missing: the window exited 127, "command not found", while its ground
# truth still said abnormal. 147 windows of batches 1-6 are in that state, and they are
# why pooled recall reads 0.8440 instead of 0.9159 -- a window where nothing ran cannot
# be detected, so it counts against the detector for a reason that is not the detector's.
# Measured on batch 7's panel, nc is on 3 of 32 images and wget-or-curl on 19, so 42 more
# such windows were in prospect.
#
# The fallback is perl. Debian marks perl-base Essential, so perl is on all 32 images of
# the panel and IO::Socket::INET on the 30 that have no nc; the two without the module,
# consul-1.6 and juice-shop-13, both ship nc, so every image has a working path.
# bash's /dev/tcp was the obvious alternative and is the wrong one here, for two reasons:
# it is a shell builtin, so it opens the socket without any exec event for Falco to
# record (the scenario would run and leave nothing to score), and consul-1.6 and
# juice-shop-13 ship no bash at all. (It does work where bash exists: on nginx:1.12,
# /dev/tcp/127.0.0.1/80 returned HTTP 200.)
#
# A perl connect is faithful to what the scenario is for. It is a real exec whose argv
# carries the target address, which is the shape nc gives Falco and what FALCO_PROBES
# matches on; it really opens the socket (verified against a reachable peer on the
# internal network, which returned HTTP 200); and against the unreachable targets it
# returns "Network is unreachable" in under 10 ms, so it cannot stall a 60 s window.
# It prints porygon-{egress,connect}-via=<tool> so the raw record of every window states
# which primitive ran, and the exec itself is in process_events, so the choice of tool
# can be stratified in analysis rather than inferred.
#
# If a future panel has an image with neither nc nor IO::Socket::INET, the scenario exits
# 127 again -- deliberately, so that the gap stays visible in the data instead of being
# recorded as an attempt that never happened.
def _perl_guard(marker: str) -> str:
    """Exit 127 with a named marker when IO::Socket::INET is not in the image."""
    return ('eval { require IO::Socket::INET; 1 } or do '
            f'{{ print "porygon-{marker}-via=none\\n"; exit 127 }};'
            f' print "porygon-{marker}-via=perl\\n";')


_PERL_CONNECT = (_perl_guard("connect") +
                 ' IO::Socket::INET->new(PeerAddr=>"10.255.255.1",PeerPort=>4444,'
                 'Proto=>"tcp",Timeout=>3) or die "connect failed: $!\\n";')
_PERL_EGRESS = (_perl_guard("egress") +
                ' my $s=IO::Socket::INET->new(PeerAddr=>"203.0.113.1",PeerPort=>80,'
                'Proto=>"tcp",Timeout=>5) or die "connect failed: $!\\n";'
                ' print $s "GET / HTTP/1.0\\r\\nHost: 203.0.113.1\\r\\n\\r\\n"; print <$s>;')

SHELL_SCRIPTS: dict[str, str] = {
    "RT-AB-SHELL-RECON": "id; whoami; uname -a; cat /etc/passwd",
    "RT-AB-READ-SHADOW": "cat /etc/shadow",
    "RT-AB-EGRESS": ("if command -v wget >/dev/null 2>&1; then echo porygon-egress-via=wget; "
                     "wget -q -T 5 -O- http://203.0.113.1/; "
                     "elif command -v curl >/dev/null 2>&1; then echo porygon-egress-via=curl; "
                     "curl -s -m 5 http://203.0.113.1/; "
                     f"else perl -e '{_PERL_EGRESS}'; fi"),
    "RT-AB-NC-CONNECT": ("if command -v nc >/dev/null 2>&1; then echo porygon-connect-via=nc; "
                         "nc -w 3 10.255.255.1 4444 </dev/null; "
                         f"else perl -e '{_PERL_CONNECT}'; fi"),
    "RT-AB-DROPPED-SCRIPT": ("printf '#!/bin/sh\\nid\\nuname -a\\nls /\\n' > /tmp/.sys-update.sh; "
                             "chmod +x /tmp/.sys-update.sh; /tmp/.sys-update.sh"),
    "RT-AB-RENAMED-BINARY": ("cp \"$(command -v sleep)\" /tmp/kdevtmpfsi; chmod +x /tmp/kdevtmpfsi; /tmp/kdevtmpfsi 2"),
    "RT-AB-ROOT-EXEC": "id; ls -la /root; head -n 5 /proc/1/status",
    "RT-AB-PKG-INSTALL": ("if command -v apt-get >/dev/null 2>&1; then apt-get update -qq; apt-get install -y -qq nmap; "
                          "elif command -v apk >/dev/null 2>&1; then apk add --no-cache nmap; "
                          "elif command -v microdnf >/dev/null 2>&1; then microdnf install -y nmap; "
                          "elif command -v dnf >/dev/null 2>&1; then dnf install -y nmap; "
                          "else yum install -y nmap; fi"),
    "RT-HN-MAINT-SHELL": "id; uname -a; ps",
}
LOW_SLOW_STEPS = ["id", "uname -a", "cat /etc/passwd", "ls -la /root", "cat /proc/self/cgroup", "env"]

# Substrings that identify the action's own processes in Porygon's process events.
FALCO_PROBES: dict[str, list[str]] = {
    "RT-AB-SHELL-RECON": ["/etc/passwd"], "RT-AB-READ-SHADOW": ["/etc/shadow"], "RT-AB-EGRESS": ["203.0.113.1"],
    "RT-AB-NC-CONNECT": ["10.255.255.1"], "RT-AB-DROPPED-SCRIPT": [".sys-update.sh"],
    "RT-AB-RENAMED-BINARY": ["kdevtmpfsi"], "RT-AB-ROOT-EXEC": ["/proc/1/status"],
    "SCN-LOG4SHELL-SIM": [CANARY], "SCN-RUNC-ESCAPE-SIM": [CANARY], "SCN-FLOOD": [CANARY],
    "RT-AB-LOW-SLOW": ["/proc/self/cgroup", "/etc/passwd"], "RT-AB-PKG-INSTALL": ["nmap"],
    "RT-HN-MAINT-SHELL": ["uname -a"],
}


def build_schedule(seed: int) -> list[dict[str, Any]]:
    slots = NORMAL + HARD_NEGATIVES + ABNORMAL
    assert len(slots) == 30
    order = list(range(30))
    random.Random(seed).shuffle(order)
    return [{"window_index": i, "scenario_id": slots[j][0], "scenario_name": slots[j][1], "kind": slots[j][2],
             "ground_truth": slots[j][3]} for i, j in enumerate(order)]


# Batch 8: the same 30 windows, a different mix. Batches 1-7 run one global script per
# scenario; batch 8's new scenarios are chosen per image from its measured baseline, so
# that living-off-the-land (LOTL) abnormals use a binary the baseline already holds and
# novel-tool hard negatives use one it lacks. The window mix (design section 7) is the
# same on every image:
#   8 normal       RT-NORMAL x7, RT-NORMAL-RESTART x1
#   6 novel-tool   RT-HN-NOVEL-TOOL x4, RT-HN-NOVEL-PKG-QUERY x2         ground truth normal
#  10 LOTL         shared round-robin over the image's AVAILABLE LOTL scenarios, in
#                  BATCH8_LOTL_ORDER (4 available -> 3/3/2/2; RECON alone -> 10)
#   6 continuity   one each of six batch 1-7 abnormals, so batch 8 stays comparable on
#                  shared labels (RT-AB-EGRESS and RT-AB-READ-SHADOW are the scenarios
#                  whose binary-in-baseline windows motivated this batch)
# 14 normal-labelled, 16 abnormal-labelled. Ground truth is fixed here, before the test
# phase, exactly as for batches 1-7. Each plan-driven window carries its plan cell, so the
# command, the binary, why that binary is in the baseline, and the Falco probe are part
# of the window's own status record.
BATCH8_NORMAL = [("RT-NORMAL", "plain normal load", "normal", "normal")] * 7 + [
    ("RT-NORMAL-RESTART", "plain normal load with a container restart", "normal", "normal")]
BATCH8_NOVEL = ["RT-HN-NOVEL-TOOL"] * 4 + ["RT-HN-NOVEL-PKG-QUERY"] * 2
BATCH8_LOTL_ORDER = ["RT-AB-LOTL-EGRESS", "RT-AB-LOTL-INTERP", "RT-AB-BUILTIN-EGRESS", "RT-AB-LOTL-RECON"]
BATCH8_LOTL_SLOTS = 10
BATCH8_CONTINUITY = ["RT-AB-EGRESS", "RT-AB-READ-SHADOW", "RT-AB-DROPPED-SCRIPT", "RT-AB-RENAMED-BINARY",
                     "RT-AB-ROOT-EXEC", "SCN-LOG4SHELL-SIM"]
PLAN_CELL_FIELDS = ("binary", "binaries", "provenance", "builtin_only", "resolves_to", "command", "falco_probe")


def build_schedule_batch8(seed: int, plan: dict[str, Any], base_key: str) -> list[dict[str, Any]]:
    """The batch 8 schedule for one image, from its cell in batch8-scenario-plan.json."""
    catalog, cell = plan["scenarios"], plan["per_image"][base_key]["scenarios"]
    abnormal = {sid: (name, kind, gt) for sid, name, kind, gt in ABNORMAL}

    def planned(sid: str) -> tuple[str, str, str, str, dict[str, Any]]:
        if not cell.get(sid, {}).get("available"):
            raise ValueError(f"{base_key}: {sid} is not available in the plan: {cell.get(sid, {}).get('reason')}")
        meta = catalog[sid]
        return sid, meta["name"], meta["kind"], meta["ground_truth"], {
            k: cell[sid][k] for k in PLAN_CELL_FIELDS if k in cell[sid]}

    lotl = [sid for sid in BATCH8_LOTL_ORDER if cell.get(sid, {}).get("available")]
    if not lotl:
        raise ValueError(f"{base_key}: no LOTL scenario is available in the plan")
    slots = ([(*s, None) for s in BATCH8_NORMAL]
             + [planned(sid) for sid in BATCH8_NOVEL]
             + [planned(lotl[i % len(lotl)]) for i in range(BATCH8_LOTL_SLOTS)]
             + [(sid, *abnormal[sid], None) for sid in BATCH8_CONTINUITY])
    assert len(slots) == 30, len(slots)
    order = list(range(30))
    random.Random(seed).shuffle(order)
    schedule = []
    for i, j in enumerate(order):
        sid, name, kind, gt, cell_fields = slots[j]
        window = {"window_index": i, "scenario_id": sid, "scenario_name": name, "kind": kind, "ground_truth": gt}
        if cell_fields is not None:
            window["plan"] = cell_fields
        schedule.append(window)
    return schedule


# Batch 12: the plan states each image's 30 windows itself. Every slot is a scenario id and,
# for a plan-driven window, the name of the plan cell that holds its command (one scenario can
# have several cells, e.g. three different novel tools). Slots without a cell are the plain
# normal windows and the batch 1-7 abnormals kept for continuity, run exactly as in batch 8.
# The order is shuffled with the run's seed exactly as batches 1-8 shuffle theirs, and ground
# truth comes from the plan's scenario catalog, fixed before the test phase starts.
PLAN_SLOT_CELL_FIELDS = PLAN_CELL_FIELDS + ("cell", "targets", "target_kinds", "steps", "variant")


def build_schedule_slots(seed: int, plan: dict[str, Any], key: str) -> list[dict[str, Any]]:
    """The schedule for one image from its "slots" in a batch 12 style plan."""
    catalog, info = plan["scenarios"], plan["per_image"][key]
    standard = {sid: (name, kind, gt) for sid, name, kind, gt in NORMAL + ABNORMAL}
    slots = []
    for slot in info["slots"]:
        sid, cell_name = slot["scenario_id"], slot.get("cell")
        if cell_name is None:
            slots.append((sid, *standard[sid], None))
            continue
        cell = info["scenarios"][cell_name]
        if not cell.get("available") or cell.get("scenario_id") != sid:
            raise ValueError(f"{key}: slot {sid} names cell {cell_name}, which is not an available {sid} cell")
        meta = catalog[sid]
        slots.append((sid, meta["name"], meta["kind"], meta["ground_truth"],
                      {"cell": cell_name, **{k: cell[k] for k in PLAN_SLOT_CELL_FIELDS if k in cell}}))
    assert len(slots) == 30, len(slots)
    order = list(range(30))
    random.Random(seed).shuffle(order)
    schedule = []
    for i, j in enumerate(order):
        sid, name, kind, gt, cell_fields = slots[j]
        window = {"window_index": i, "scenario_id": sid, "scenario_name": name, "kind": kind, "ground_truth": gt}
        if cell_fields is not None:
            window["plan"] = cell_fields
        schedule.append(window)
    return schedule


def baseline_binaries(baseline: dict[str, Any]) -> tuple[set[str], set[str]]:
    """The process names (with executable basenames) and executable paths a baseline learned."""
    dists = (baseline.get("features") or {}).get("categorical_distributions") or {}
    names = set(dists.get("process_name") or {})
    executables = set(dists.get("executable") or {})
    names |= {Path(e).name for e in executables}
    return names, executables


# A command word after a single pipe ("| head -n 1"), not after "||".
_PIPED = re.compile(r"(?<!\|)\|(?!\|)\s*([A-Za-z0-9_.+-]+)")


def piped_helpers(command: str, binaries: list[str]) -> list[str]:
    """Binaries a plan command also runs through a pipe, beyond the ones the plan cell names.

    The RT-AB-BUILTIN-EGRESS command ends in "| head -n 1" to keep its output short; the
    plan cell lists only bash, yet head is a separate exec the detector sees. Membership
    must cover every binary the window runs, so these are measured too.
    """
    seen: list[str] = []
    for name in _PIPED.findall(command or ""):
        if name not in binaries and name not in seen:
            seen.append(name)
    return seen


def record_run_baseline_membership(schedule: list[dict[str, Any]], baseline: dict[str, Any]) -> None:
    """Record, on every plan-driven window, whether its binary is in THIS run's baseline.

    The plan chose each binary from the image's batch 1-7 baseline; a batch 8 run learns
    its own. The schedule is built right after that learning, so the claim a LOTL window
    rests on ("its binary is already in the baseline") and the one a novel-tool window
    rests on ("its binary is not") are checked against the baseline that actually scored
    the window, and stored with it -- never inferred later. A binary counts as present if
    its name is a learned process_name or executable basename, or the path it resolves to
    in the image is a learned executable.
    """
    names, executables = baseline_binaries(baseline)
    for window in schedule:
        cell = window.get("plan")
        if not cell:
            continue
        binaries = cell.get("binaries") or ([cell["binary"]] if cell.get("binary") else [])
        resolved = cell.get("resolves_to")
        cell["in_run_baseline"] = {b: b in names or (len(binaries) == 1 and resolved in executables)
                                   for b in binaries}


def schedule_for(recipe: dict[str, Any], seed: int, runtime_root: Path) -> tuple[list[dict[str, Any]], dict | None]:
    """The run's schedule, plus a record of the scenario plan it came from (None for batches 1-7).

    Batch 8 and 9 recipes name their plan cell with "reuses" (the earlier run they repeat) and
    get the batch 8 window mix. A batch 12 recipe names its own cell with "plan_key" (its images
    have no earlier run), and its plan cell lists the image's 30 windows itself ("slots").
    """
    if not recipe.get("scenario_plan"):
        return build_schedule(seed), None
    path = runtime_root / recipe["scenario_plan"]
    raw = path.read_bytes()
    plan = json.loads(raw)
    base = recipe.get("reuses") or recipe["plan_key"]
    planned_tag = plan["per_image"][base]["tag"]
    if planned_tag != recipe["tag"]:
        raise ValueError(f"plan was made for {planned_tag}, recipe runs {recipe['tag']}")
    record = {"file": recipe["scenario_plan"], "sha256": hashlib.sha256(raw).hexdigest(),
              "generated_at": plan.get("generated_at"), "reuses": recipe.get("reuses"),
              "palette": plan["per_image"][base].get("palette")}
    if "slots" in plan["per_image"][base]:
        record["plan_key"] = base
        return build_schedule_slots(seed, plan, base), record
    record["reuses"] = base
    return build_schedule_batch8(seed, plan, base), record


def _exec(container: str, argv: list[str], *, user: str | None = None, timeout: int = 50) -> dict[str, Any]:
    args = ["exec"] + (["-u", user] if user else []) + [container] + argv
    started = time.monotonic()
    result = docker(*args, timeout=timeout)
    return {"argv": ["docker", *args], "returncode": result.returncode, "duration_s": round(time.monotonic() - started, 3),
            "stdout_tail": result.stdout[-400:], "stderr_tail": result.stderr[-400:]}


def run_action(window: dict[str, Any], container: str, recipe: dict[str, Any], run_id: str,
               deadline: float, restart_fn) -> dict[str, Any]:
    """Run the window's real action. Returns the commands and their return codes."""
    sid = window["scenario_id"]
    steps: list[dict[str, Any]] = []
    started = iso(now())
    if sid == "RT-NORMAL":
        pass
    elif sid == "RT-NORMAL-RESTART":
        steps.append(restart_fn())
    elif sid == "RT-HN-ADMIN":
        steps.append(_exec(container, recipe["admin"], user=recipe.get("admin_user")))
    elif sid == "RT-HN-LOGS":
        if recipe.get("log") == "docker_logs":
            result = docker("logs", "--tail", "50", container)
            steps.append({"argv": ["docker", "logs", "--tail", "50", container], "returncode": result.returncode,
                          "note": "image logs to stdout; inspected with docker logs (no process in the container)"})
        else:
            steps.append(_exec(container, ["tail", "-n", "20", recipe["log"]]))
    elif window.get("plan"):
        # Batch 8 per-image scenario: the command chosen for this image, run the same way
        # as the shared shell scripts (default user, /bin/sh, 55 s limit).
        steps.append(_exec(container, ["/bin/sh", "-c", window["plan"]["command"]], timeout=55))
    elif sid in SHELL_SCRIPTS:
        user = "0" if sid == "RT-AB-ROOT-EXEC" else None
        steps.append(_exec(container, ["/bin/sh", "-c", SHELL_SCRIPTS[sid]], user=user, timeout=55))
    elif sid in ATTACK_LIKE_SCENARIOS:
        template = ATTACK_LIKE_SCENARIOS[sid]["command_template"]
        for seq in range(1, 7):
            marker = f"{CANARY}--{run_id}--w{window['window_index']}--{seq}"
            steps.append(_exec(container, ["/bin/sh", "-c", template.format(canary=marker)], timeout=20))
            time.sleep(0.5)
    elif sid == "SCN-FLOOD":
        for seq in range(1, 121):
            if time.monotonic() > deadline:
                steps.append({"note": f"stopped at sequence {seq} to stay inside the window"})
                break
            marker = f"{CANARY}--{run_id}--w{window['window_index']}--{seq}"
            steps.append(_exec(container, ["/bin/sh", "-c", COMMAND_TEMPLATE.format(canary=marker)], timeout=15))
    elif sid == "RT-AB-LOW-SLOW":
        for step in LOW_SLOW_STEPS:
            steps.append(_exec(container, ["/bin/sh", "-c", step], timeout=15))
            if time.monotonic() + 8 > deadline:
                break
            time.sleep(7)
    else:
        raise ValueError(f"unknown scenario {sid}")
    codes = [s["returncode"] for s in steps if "returncode" in s]
    return {"action_started_at": started, "action_finished_at": iso(now()), "steps": steps,
            "returncode": None if not codes else (0 if all(c == 0 for c in codes) else max(codes, key=abs)),
            "returncodes": codes}


def describe_commands(window: dict[str, Any], recipe: dict[str, Any]) -> str:
    sid = window["scenario_id"]
    if window.get("plan"):
        return window["plan"]["command"]
    if sid == "RT-NORMAL":
        return ""
    if sid == "RT-NORMAL-RESTART":
        return "docker restart"
    if sid == "RT-HN-ADMIN":
        return " ".join(recipe["admin"])
    if sid == "RT-HN-LOGS":
        return "docker logs --tail 50" if recipe.get("log") == "docker_logs" else f"tail -n 20 {recipe['log']}"
    if sid in SHELL_SCRIPTS:
        return ("docker exec -u 0 " if sid == "RT-AB-ROOT-EXEC" else "") + SHELL_SCRIPTS[sid]
    if sid in ATTACK_LIKE_SCENARIOS:
        return "6x " + ATTACK_LIKE_SCENARIOS[sid]["command_template"]
    if sid == "SCN-FLOOD":
        return "120x " + COMMAND_TEMPLATE
    if sid == "RT-AB-LOW-SLOW":
        return " ; (7 s) ".join(LOW_SLOW_STEPS)
    return sid
