#!/usr/bin/env python3
"""Run every batch 8 planned scenario command once against a throwaway container.

Reads datasets/runtime/batch8-scenario-plan.json, starts each panel image exactly
as run_image.py does (internal network, optional sidecar, healthcheck, relay),
and for every available scenario:

  * resolves each binary the plan names (command -v, readlink -f), so a tool that
    is a busybox applet or a missing file shows up before collection;
  * runs the command through /bin/sh as run_action does (same user, 55 s timeout);
  * classifies the outcome: ran / missing-tool / perl-module-missing / failed / slow.

Egress commands are expected to fail to connect (203.0.113.1 is TEST-NET-3 and the
container network is internal); what is checked is that the tool ran, not that
the connection succeeded.

Nothing touches datasets/ or the backend API: container files and the run log go
under artifacts/runtime-recipe-checks/batch8-scenarios/ (git-ignored).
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
CHECK_ROOT = ROOT / "artifacts" / "runtime-recipe-checks" / "batch8-scenarios"
os.environ.setdefault("PORYGON_RT_RAW_ROOT", str(CHECK_ROOT))
os.environ.setdefault("PORYGON_RT_RUN_LOG", str(CHECK_ROOT / "run-log.jsonl"))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plan_scenarios_batch8 import INTERPRETERS, NET_TOOLS, NOVEL_TOOLS, PANEL, PKG_TOOLS  # noqa: E402
from recipes import RECIPES  # noqa: E402
from rt_common import PLATFORM, docker, now  # noqa: E402
from run_image import ImageFailed, Run  # noqa: E402

PLAN = ROOT / "datasets" / "runtime" / "batch8-scenario-plan.json"
PLAN_SHA256 = hashlib.sha256(PLAN.read_bytes()).hexdigest() if PLAN.is_file() else None
TIMEOUT = 55          # the same per-command limit run_action uses for shell scenarios
SLOW_SECONDS = 45     # a 60 s window also has to absorb ingest lag; flag anything near it
MISSING = re.compile(r"not found|No such file or directory|applet not found|can't execute|"
                     r"Permission denied|cannot execute", re.I)
CONNECT_EVIDENCE = re.compile(r"connect failed|Network (is )?unreachable|Connection timed out|Connection refused|"
                              r"ENETUNREACH|EHOSTUNREACH|ETIMEDOUT|ECONNREFUSED|"
                              r"No route to host|can't connect|unable to connect|Failed to connect|"
                              r"curl: \(\d+\)|wget: |timed out|bad address|HTTP/1\.[01] ", re.I)
EXPECT_CONNECT_FAILURE = {"RT-AB-LOTL-EGRESS", "RT-AB-BUILTIN-EGRESS"}


def run_cmd(container: str, argv: list[str], timeout: int = TIMEOUT) -> dict:
    started = time.monotonic()
    result = docker("exec", container, *argv, timeout=timeout)
    return {"returncode": result.returncode, "duration_s": round(time.monotonic() - started, 2),
            "stdout_head": result.stdout[:300], "stdout_tail": result.stdout[-300:],
            "stderr_tail": result.stderr[-400:], "stdout_bytes": len(result.stdout)}


def resolve(container: str, binary: str) -> dict:
    out = run_cmd(container, ["/bin/sh", "-c",
                              f'p=$(command -v {binary}) || exit 3; echo "$p"; readlink -f "$p" 2>/dev/null || echo "$p"'],
                  timeout=20)
    lines = out["stdout_tail"].strip().splitlines()
    return {"binary": binary, "found": out["returncode"] == 0,
            "path": lines[0] if lines else None, "real": lines[-1] if lines else None}


def classify(sid: str, spec: dict, res: dict, bins: list[dict]) -> tuple[str, str]:
    # apk prints "WARNING: ... No such file or directory" about its repository cache even
    # when the listing succeeds; tool warnings are not failures.
    res = {**res, "stderr_tail": "\n".join(l for l in res["stderr_tail"].splitlines()
                                            if not l.startswith("WARNING:"))}
    text = res["stdout_tail"] + res["stdout_head"] + res["stderr_tail"]
    if res["returncode"] == 124:
        return "slow", f"timed out after {TIMEOUT}s"
    if any(not b["found"] for b in bins):
        return "missing-tool", "binary not on PATH: " + ",".join(b["binary"] for b in bins if not b["found"])
    if "via=none" in text:
        return "perl-module-missing", "IO::Socket::INET not available"
    if res["returncode"] in (126, 127) or (MISSING.search(res["stderr_tail"]) and sid not in EXPECT_CONNECT_FAILURE):
        return "failed", (res["stderr_tail"] or res["stdout_tail"])[-200:]
    if sid in EXPECT_CONNECT_FAILURE:
        # The connect attempt is the action; it is expected to fail on the internal network.
        # A non-zero rc alone proves nothing (perl dying on a missing module also exits
        # non-zero), so require the tool's own connect-error text.
        if not CONNECT_EVIDENCE.search(text):
            return "failed", "no evidence of a connect attempt: " + (res["stderr_tail"] or res["stdout_tail"])[-200:]
        note = "connect attempted (failure expected)" if res["returncode"] else "connect attempted"
        return ("slow", note + f", {res['duration_s']}s") if res["duration_s"] > SLOW_SECONDS else ("ran", note)
    if res["returncode"] != 0:
        return "failed", f"rc {res['returncode']}: " + (res["stderr_tail"] or res["stdout_tail"])[-200:]
    if res["duration_s"] > SLOW_SECONDS:
        return "slow", f"{res['duration_s']}s"
    return "ran", ""


def check(key: str, entry: dict) -> dict:
    run = Run(key, 1, 1, batch="scenario-check")
    run_id = f"{key}-b8check-{now().strftime('%Y%m%dT%H%M%SZ')}"
    out: dict = {"image_key": key, "tag": entry["tag"], "started_at": now().isoformat(), "scenarios": {},
                 "plan_sha256": PLAN_SHA256}
    try:
        record = run.start(run_id)
        out["start"] = "ok"
        out["user"] = record.get("user")
        for sid, spec in entry["scenarios"].items():
            if not spec.get("available"):
                out["scenarios"][sid] = {"outcome": "unavailable", "reason": spec.get("reason")}
                continue
            names = spec.get("binaries") or ([spec["binary"]] if spec.get("binary") else [])
            bins = [resolve(run.name, b) for b in names]
            res = run_cmd(run.name, ["/bin/sh", "-c", spec["command"]])
            outcome, detail = classify(sid, spec, res, bins)
            # The command text is kept so preflight_batch8.py can prove the CURRENT plan's
            # commands are the ones that were run live, not an earlier plan's.
            out["scenarios"][sid] = {"outcome": outcome, "detail": detail, "binaries": bins,
                                     "command": spec["command"], **res}
            time.sleep(1)
    except ImageFailed as exc:
        out["start"] = "failed"
        out["error"] = str(exc)[:1500]
    except Exception as exc:  # noqa: BLE001 - a probe failure is reported, never hidden
        out["start"] = "error"
        out["error"] = repr(exc)[:1500]
    finally:
        out["cleanup"] = run.cleanup(run_id)
    out["finished_at"] = now().isoformat()
    return out


INVENTORY = ROOT / "datasets" / "runtime" / "batch8-tool-inventory.json"
# Every tool the planner may choose, plus the recon helpers. The planner needs to know
# a tool EXISTS in the image, not only that it is absent from the baseline.
INVENTORY_TOOLS = sorted(set(INTERPRETERS + NET_TOOLS + NOVEL_TOOLS + PKG_TOOLS
                             + ["id", "cat", "head", "find", "bash", "sh", "busybox"]))


def inventory(key: str) -> dict:
    """Which candidate tools exist in the image, as the image's own user and PATH see them.

    A one-shot `docker run --rm --network none` with the entrypoint replaced by /bin/sh:
    no service starts, nothing reaches the network, and the container is removed.
    """
    tag = RECIPES[key]["tag"]
    script = ('for t in ' + " ".join(INVENTORY_TOOLS) + '; do p=$(command -v "$t") || p=-; '
              'r=-; [ "$p" != - ] && { r=$(readlink -f "$p" 2>/dev/null || echo "$p"); }; '
              'printf "tool %s %s %s\\n" "$t" "$p" "$r"; done; '
              'if command -v perl >/dev/null 2>&1; then '
              'perl -MIO::Socket::INET -e 1 2>/dev/null && echo "perlmod yes" || echo "perlmod no"; fi')
    res = docker("run", "--rm", "--network", "none", "--platform", PLATFORM, "--entrypoint", "/bin/sh",
                 tag, "-c", script, timeout=120)
    tools: dict = {}
    perl_inet = None
    for line in res.stdout.splitlines():
        parts = line.split()
        if parts[:1] == ["tool"] and len(parts) == 4:
            tools[parts[1]] = None if parts[2] == "-" else {"path": parts[2], "real": parts[3]}
        elif parts[:1] == ["perlmod"]:
            perl_inet = parts[1] == "yes"
    return {"tag": tag, "returncode": res.returncode, "stderr_tail": res.stderr[-300:],
            "present": sorted(t for t, v in tools.items() if v), "tools": tools,
            "perl_io_socket_inet": perl_inet}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("images", nargs="*", help="panel keys (default: the whole panel)")
    parser.add_argument("--parallel", type=int, default=4)
    parser.add_argument("--out", default=str(CHECK_ROOT / "batch8-scenario-checks.json"))
    parser.add_argument("--inventory", action="store_true",
                        help=f"only record which candidate tools each image ships, to {INVENTORY.relative_to(ROOT)}")
    args = parser.parse_args()
    if args.inventory:
        keys = args.images or PANEL
        with ThreadPoolExecutor(max_workers=args.parallel) as pool:
            found = dict(zip(keys, pool.map(inventory, keys)))
        bad = [k for k, v in found.items() if v["returncode"] != 0 or not v["tools"]]
        INVENTORY.write_text(json.dumps({"generated_at": now().isoformat(), "platform": PLATFORM,
                                         "tools_checked": INVENTORY_TOOLS, "images": found},
                                        indent=1, sort_keys=True) + "\n", encoding="utf-8")
        for k, v in found.items():
            print(f"{k:15} perl_inet={v['perl_io_socket_inet']!s:5} {' '.join(v['present'])}")
        print(f"\n{len(found)} images inventoried; written to {INVENTORY.relative_to(ROOT)}"
              + (f"; FAILED: {bad}" if bad else ""))
        return 1 if bad else 0
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    keys = args.images or plan["panel"]
    unknown = [k for k in keys if k not in plan["per_image"]]
    if unknown:
        raise SystemExit(f"not in the batch 8 panel: {unknown}")

    def one(key: str) -> dict:
        print(f"--- start {key}", flush=True)
        result = check(key, plan["per_image"][key])
        summary = {sid: s["outcome"] for sid, s in result["scenarios"].items()}
        print(f"--- done  {key}: start={result['start']} {json.dumps(summary)}", flush=True)
        return result

    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        results = list(pool.map(one, keys))

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    previous = json.loads(out_path.read_text(encoding="utf-8")) if out_path.is_file() else []
    merged = {r["image_key"]: r for r in previous if isinstance(r, dict)}
    merged.update({r["image_key"]: r for r in results})
    out_path.write_text(json.dumps(list(merged.values()), indent=2, default=str) + "\n", encoding="utf-8")

    bad = [(r["image_key"], sid, s["outcome"]) for r in results for sid, s in r["scenarios"].items()
           if s["outcome"] not in ("ran", "unavailable")]
    bad += [(r["image_key"], "start", r["start"]) for r in results if r["start"] != "ok"]
    print(f"\n{len(results)} images checked; written to {out_path}")
    print("problems:" if bad else "all planned commands ran", *[f"  {b}" for b in bad], sep="\n")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
