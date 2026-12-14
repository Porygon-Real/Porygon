#!/usr/bin/env python3
"""Add batch 9's sections to datasets/runtime/readme.md, keeping every earlier batch's text.

Every figure comes from the exported tables (windows.csv, plan_windows-batch9.csv),
summary.json, the batch 9 records and each run's raw/<key>/workload.json and
egress-sink.log; nothing is typed in by hand. Re-running replaces the batch 9 sections
it added before. Run only this script for batch 9.

Batch 9 reruns the batch 8 panel with batch 8's scenario plan, so its tables are built
with batch 8's helpers (update_readme_batch8), pointed at batch 9. What it adds is what
batch 9 changed: the per-application workload and the dummy outside server that the
egress scenarios now reach, and a per-scenario comparison with batch 8.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import update_readme_batch8 as b8  # noqa: E402
from rt_common import RUNTIME_ROOT  # noqa: E402
from update_readme_batch2 import count_word  # noqa: E402
from update_readme_batch7 import batches, results_table  # noqa: E402

BATCH = "batch9"
EARLIER = "batch8"
START = "## Batch 9 (batch 8 panel rerun with application workload and an egress sink)"
LIMITS = "## Limits"
LIMITS_MARK = "- Batch 9 reruns"
EGRESS = ("RT-AB-EGRESS", "RT-AB-LOTL-EGRESS", "RT-AB-BUILTIN-EGRESS")


def workload_table(root: Path, keys: list[str]) -> tuple[str, int, int]:
    lines = ["| Image | Workload profile | Operations | Successful | Errors |", "|---|---|---:|---:|---:|"]
    total_ok = total_err = 0
    for key in keys:
        record = json.loads((root / "raw" / key / "workload.json").read_text(encoding="utf-8")) \
            if (root / "raw" / key / "workload.json").is_file() else {}
        runs = record.get("runs") or []
        ok = sum(int(r.get("ok") or 0) for r in runs)
        err = sum(int(r.get("error") or 0) for r in runs)
        profile = next(((r.get("workload") or {}).get("profile") for r in runs if r.get("workload")), "n/a")
        ops = next((", ".join(o["name"] for o in (r.get("workload") or {}).get("operations") or [])
                    for r in runs if r.get("workload")), "")
        total_ok, total_err = total_ok + ok, total_err + err
        lines.append(f"| {key} | `{profile}` | {ops} | {ok} | {err} |")
    return "\n".join(lines), total_ok, total_err


def sink_requests(root: Path, keys: list[str]) -> tuple[int, int]:
    """Requests the dummy servers logged from the monitored containers (not their own readiness probe)."""
    total = images = 0
    for key in keys:
        path = root / "raw" / key / "egress-sink.log"
        if not path.is_file():
            continue
        n = sum(1 for line in path.read_text(encoding="utf-8").splitlines()
                if '"' in line and " 127.0.0.1 " not in line)
        total += n
        images += bool(n)
    return total, images


def egress_table(windows: list[dict[str, str]]) -> str:
    lines = ["| Scenario | Windows | Action exit 0 | Seen by Falco | Incidents raised |", "|---|---:|---:|---:|---:|"]
    by: dict[str, list[dict[str, str]]] = defaultdict(list)
    for w in windows:
        if w["scenario_id"] in EGRESS:
            by[w["scenario_id"]].append(w)
    for sid in EGRESS:
        rows = by.get(sid, [])
        ok = sum(1 for r in rows if r.get("action_returncode") == "0")
        seen = sum(1 for r in rows if r.get("action_seen_by_falco") == "True")
        lines.append(f"| `{sid}` | {len(rows)} | {ok} | {seen} | {b8.rate(sum(b8.flagged(r) for r in rows), len(rows))} |")
    return "\n".join(lines)


def compare_with_batch8(all_windows: list[dict[str, str]]) -> str:
    """Incidents per scenario, batch 8 against batch 9: same images, same scenario plan."""
    cells: dict[tuple[str, str], list[bool]] = defaultdict(list)
    truth: dict[str, str] = {}
    for w in all_windows:
        if w.get("batch") in (EARLIER, BATCH) and w.get("porygon_verdict") not in ("", None):
            cells[(w["scenario_id"], w["batch"])].append(b8.flagged(w))
            truth[w["scenario_id"]] = w["ground_truth"]
    lines = ["| Scenario | Ground truth | Batch 8 incidents | Batch 9 incidents |", "|---|---|---:|---:|"]
    for sid in sorted(truth, key=lambda s: (truth[s], s)):
        b8_hits, b9_hits = cells.get((sid, EARLIER), []), cells.get((sid, BATCH), [])
        lines.append(f"| `{sid}` | {truth[sid]} | {b8.rate(sum(b8_hits), len(b8_hits))} | "
                     f"{b8.rate(sum(b9_hits), len(b9_hits))} |")
    return "\n".join(lines)




def builtin_egress_note(root: Path, all_windows: list[dict[str, str]]) -> str:
    """Why RT-AB-BUILTIN-EGRESS raises more incidents in batch 9 than in batch 8.

    Its command opens /dev/tcp with a bash builtin and, only if that connect succeeds,
    runs `cat` to read the reply, piped through `head` (which runs either way). In batch 8
    the connect always failed, so `cat` never ran; in batch 9 the dummy server answers, so
    it does. Every figure is read from the exported windows and rule matches.
    """
    sid = "RT-AB-BUILTIN-EGRESS"
    changed = sorted({w["scenario_id"] for w in all_windows if w.get("batch") in (EARLIER, BATCH)}
                     - {sid})
    rates: dict[tuple[str, str], list[bool]] = defaultdict(list)
    for w in all_windows:
        if w.get("batch") in (EARLIER, BATCH) and w.get("porygon_verdict") not in ("", None):
            rates[(w["scenario_id"], w["batch"])].append(b8.flagged(w))
    others_changed = [c for c in changed if sum(rates[(c, EARLIER)]) != sum(rates[(c, BATCH)])]
    figures = {}
    for batch in (EARLIER, BATCH):
        windows = [w for w in all_windows if w.get("batch") == batch and w["scenario_id"] == sid
                   and w.get("porygon_verdict") not in ("", None)]
        hit = {(w["image_key"], w["window_index"]) for w in windows if b8.flagged(w)}
        by_window: dict[tuple[str, str], set[str]] = defaultdict(set)
        for m in b8.read_table(root, f"rule_matches-{batch}.csv"):
            if m.get("scenario_id") == sid and m.get("incident_eligible") == "True":
                found = re.search(r"(\S+) executed", m["summary"])
                by_window[(m["image_key"], m["window_index"])].add(found.group(1).rsplit("/", 1)[-1]
                                                                   if found else "?")
        figures[batch] = {"n": len(windows), "hit": len(hit),
                          "cat": sum(1 for k in hit if "cat" in by_window.get(k, set())),
                          "head_only": sum(1 for k in hit if by_window.get(k) == {"head"}),
                          "other": sum(1 for k in hit if by_window.get(k, set()) - {"cat", "head"})}
    f8, f9 = figures[EARLIER], figures[BATCH]
    lead = ("is the one scenario whose incident count changed" if not others_changed else
            f"changed, as did {', '.join(f'`{c}`' for c in others_changed)}")
    return (f"`{sid}` {lead}: {f8['hit']}/{f8['n']} windows in batch 8, {f9['hit']}/{f9['n']} in batch 9. "
            f"Its command opens a connection with a bash `/dev/tcp` builtin and, only if the connection "
            f"succeeds, runs `cat` to read the reply, piped through `head`, which runs either way. In batch 8 "
            f"the connection always failed, so `cat` never ran, and all {f8['hit']} incidents came from `head` "
            f"alone ({f8['head_only']} windows). In batch 9 the dummy server answers, so `cat` runs: "
            f"{f9['cat']} of the {f9['hit']} incident windows include a `cat` execution absent from the "
            f"baseline (POR-DET-004), {f9['head_only']} come from `head` alone, and {f9['other']} from any "
            f"other binary. The increase comes from the reply being read, not from the outbound connection "
            f"being detected.")

def snapshot_dir(root: Path) -> str:
    folders = sorted((root / "archive").glob("batch1-2-3-4-5-6-7-8-20*"))
    return f"archive/{folders[-1].name}/" if folders else "archive/<snapshot>/"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(RUNTIME_ROOT), help="dataset folder (default datasets/runtime)")
    args = parser.parse_args()
    root = Path(args.root)
    b8.BATCH = BATCH  # batch 8's helpers read the batch name from this module global
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8")) if (root / "summary.json").is_file() \
        else {}
    block = (summary.get("per_batch") or {}).get(BATCH)
    if not block:
        print(f"summary.json has no {BATCH} block yet; run export.py first")
        return 2
    all_windows = b8.read_table(root, "windows.csv")
    windows = [r for r in all_windows if r.get("batch") == BATCH]
    plans = {(r["image_key"], r["window_index"]): r for r in b8.read_table(root, f"plan_windows-{BATCH}.csv")}
    images = [r for r in b8.read_table(root, "images.csv") if r.get("batch") == BATCH]
    plan_record = json.loads((root / f"{BATCH}-plan.json").read_text(encoding="utf-8")) \
        if (root / f"{BATCH}-plan.json").is_file() else {}
    fixes = []
    if (root / "run-log.jsonl").is_file():
        for line in (root / "run-log.jsonl").read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("batch") == BATCH:
                fixes.append(entry)

    keys = [r["image_key"] for r in images]
    listing = ", ".join(f"{r['image_key']} (`{r['tag']}`, {r['status']})" for r in images)
    dates = sorted({r["window_start"][:10] for r in windows if r.get("window_start")})
    span = (dates[0] if len(dates) < 2 else f"{dates[0]} to {dates[-1]}") if dates else "(no windows)"
    total_hours = sum((summary["per_batch"].get(b) or {}).get("monitored_minutes", 0) for b in batches(summary)) / 60
    batch_values = ", ".join(f"`{b}`" for b in batches(summary)[:-1]) + f" or `{batches(summary)[-1]}`"
    rejected = plan_record.get("rejected") or {}
    not_run = ("" if not rejected else f"\n\n{len(rejected)} panel image(s) were not run, and by design not "
               f"replaced: " + "; ".join(f"{k}: {v}" for k, v in rejected.items()) + ".")
    failed_note = ""
    if block.get("images_failed"):
        failed_note = (f"\n\n{len(block['images_failed'])} batch 9 run(s) did not complete "
                       f"({', '.join(block['images_failed'])}); see `images.csv`.")
    sha = (plan_record.get("scenario_plan") or {}).get("sha256", "")
    table, ok, err = workload_table(root, keys)
    sink_total, sink_images = sink_requests(root, keys)

    section = f"""{START}

Batch 9 adds **no new images** and **no new scenarios**. It reruns the {block['image_count']} images of
batch 8 as `<key>-b9`, with batch 8's per-image scenario plan (`batch8-scenario-plan.json`,
sha256 `{sha[:16]}`), the same protocol (30 min learning + 30 x 60 s test windows) and **the same
Porygon (detection matcher v5)**, collected {span}. Before every run the local image was checked
to be the exact digest its earlier run recorded. Batch 9 monitored {block['monitored_minutes'] / 60:.1f}
hours ({block['windows']} test windows); the whole dataset now holds {total_hours:.1f} monitored hours.
Every table's `batch` column now takes {batch_values}.{not_run}{failed_note}

Two things change, both outside the monitored container:

- **Application workload.** Batches 1-8 drove a generic request loop through the loopback relay.
  Batch 9 replaces it with a workload chosen per application (`scripts/runtime/workload.py`): real
  pages and APIs of each web application (including some missing pages and failed logins), an
  orders table with inserts, reads, reports, updates and transactions on postgres and mariadb,
  cache reads and writes on redis, and publish/consume on rabbitmq and emqx. It runs from the
  host, during learning and test alike, at irregular intervals. Bare language images (node,
  ruby, golang, python) serve only the tiny test server their recipe starts, and their workload
  says so. What each run sent, and how every operation went, is in `raw/<key>/workload.json`.
- **A dummy outside server for egress.** In batches 1-8 the egress scenarios' target
  (203.0.113.1, TEST-NET-3) was unreachable from the run's internal network, so every connect
  failed at once. In batch 9 each run has a small server on its own internal network, and the
  monitored container's traffic to 203.0.113.1:80 is redirected to it from inside the container's
  network namespace by a helper that joins it, so the scenario commands are byte-identical to
  batch 8's and nothing leaves the machine. The redirect is re-applied after every restart. The
  server and the helper carry `com.porygon.protected=true`, which Porygon's rules exclude, so
  they add no process events. Every request the server received is in `raw/<key>/egress-sink.log`.

### Workload

{table}

In all, {ok} operations succeeded and {err} failed. These requests are answered by the
application's own long-running processes, so they add few or no process executions; their
effect is on the application's network and file activity, which this dataset does not yet export.

### Egress reaches the dummy server

{egress_table(windows)}

The dummy servers logged {sink_total} requests from the monitored containers of {sink_images}
image(s). Falco's outbound-connection rule records these connects in Falco's own log only: they
are not stored in Porygon's database and are not part of these tables.

### Batch 8 against batch 9, per scenario

{compare_with_batch8(all_windows)}

Same images, same scenario plan, same matcher: a difference between the columns comes from the
workload, the egress server, or the run itself (each run learns its own baseline and shuffles
its own windows).

{builtin_egress_note(root, all_windows)}

### Intent x novelty (batch 9)

{b8.two_by_two(windows, plans)}

### Images

{listing}.

### Same Porygon as batches 1 to 8

{b8.matcher_section(root)}

### Files added by batch 9

| File | Contents |
|---|---|
| `plan_windows-batch9.csv` | One row per plan-driven window: binary, provenance, and its membership in the run's own baseline |
| `batch9-plan.json` | The panel check: every image's digest against its earlier run, and any image not run |
| `batch9-preflight.json` | Stack health, Falco liveness, and every image's workload and egress check beforehand |
| `batch9-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `raw/<key>/workload.json` | The workload each batch 9 run sent, per operation |
| `raw/<key>/egress-sink.log` | Every request the run's dummy outside server received |
| `{snapshot_dir(root)}` | The earlier batches' tables and checksums before batch 9, used to prove they did not change |

## Results: all {count_word(len(batches(summary)))} batches

{results_table(summary)}

Batches 8 and 9 were built to sit on the detector's blind side; read the per-batch rows, not the
combined ones, to compare them with batches 1-7.

## Incidents during collection (batch 9)

{b8.incidents_section(root, fixes)}

"""
    path = root / "readme.md"
    text = path.read_text(encoding="utf-8")
    if START in text:
        text = text[:text.index(START)] + text[text.index(LIMITS, text.index(START)):]
    head, _, limits = text.partition(LIMITS)
    batch9_limits = [
        f"- Batch 9 reruns batch 8's {block['image_count']} images and scenario plan with a per-application",
        "  workload and a dummy egress server. The workload is answered by long-running processes, so it",
        "  barely shows in process events, and the egress connects Falco records are not exported yet.",
    ]
    continuation = {l.strip() for l in batch9_limits[1:]}
    limits_lines = [line for line in limits.splitlines()
                    if not line.startswith(LIMITS_MARK) and line.strip() not in continuation]
    new_text = head + section + LIMITS + "\n".join(limits_lines).rstrip() + "\n" + "\n".join(batch9_limits) + "\n"
    path.write_text(new_text, encoding="utf-8")
    print(f"readme.md updated: {len(new_text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
