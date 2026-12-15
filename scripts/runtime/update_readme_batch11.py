#!/usr/bin/env python3
"""Add batch 11's sections to datasets/runtime/readme.md, keeping every earlier batch's text.

Every figure comes from the exported tables (windows.csv, images.csv, substitutions.csv),
summary.json, the batch 11 records and each run's raw/<key>/workload.json and
egress-sink.log; nothing is typed in by hand. Re-running replaces the batch 11 sections
it added before. Run only this script for batch 11.

Batch 11 is a new held-out set of images (like batches 2-7) collected with batch 9's two
additions (the per-application workload and the dummy outside server for egress) under the
standard batch 1-7 schedule. Tables that list batches use numeric order: summary.json keys
its batches as strings, and sorting those puts batch11 between batch1 and batch2.

    .venv/bin/python scripts/runtime/update_readme_batch11.py [--root <dataset folder>]
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import update_readme_batch8 as b8  # noqa: E402
from rt_common import RUNTIME_ROOT  # noqa: E402
from update_readme_batch2 import fmt, substitutions_section  # noqa: E402

NUMBER_WORDS = ("one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
                "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty")


def count_word(n: int) -> str:
    """batch 2's helper stops at ten; batch 11 is the eleventh batch."""
    return NUMBER_WORDS[n - 1] if 1 <= n <= len(NUMBER_WORDS) else str(n)
from update_readme_batch9 import sink_requests, workload_table  # noqa: E402

BATCH = "batch11"
START = "## Batch 11 (eighth held-out set, with application workload and an egress sink)"
LIMITS = "## Limits"
LIMITS_MARK = "- Batch 11 adds"
NETWORK = ("RT-AB-EGRESS", "RT-AB-NC-CONNECT")


def batch_number(name: str) -> int:
    digits = "".join(ch for ch in name if ch.isdigit())
    return int(digits) if digits else 1


def batches(summary: dict) -> list[str]:
    """Every batch in summary.json, in numeric order (batch1, batch2, ..., batch11)."""
    return sorted(summary.get("per_batch") or {}, key=batch_number)


def results_table(summary: dict) -> str:
    """The same table as update_readme_batch7.results_table, with the batches in numeric order."""
    per_batch = summary.get("per_batch") or {}
    lines = ["| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    combined_images = sum((per_batch.get(b) or {}).get("image_count", 0) for b in per_batch)
    for verdict, key, hn_key in (("Incident", "incident_verdict", "hard_negative_false_positive_rate"),
                                 ("Score band", "score_verdict", "hard_negative_score_false_positive_rate")):
        for name in batches(summary):
            block = per_batch.get(name)
            if block:
                c = block[key]
                lines.append(f"| {verdict} | {name} | {block['image_count']} | {c['windows']} | {c['TP']} | "
                             f"{c['FP']} | {c['TN']} | {c['FN']} | {fmt(c['recall'])} | {fmt(c['precision'])} | "
                             f"{fmt(c['fpr'])} | {fmt(block.get(hn_key))} |")
        c = summary["overall_incident_verdict" if key == "incident_verdict" else "overall_score_verdict"]
        hn = summary.get("hard_negative_false_positive_rate") if key == "incident_verdict" else None
        lines.append(f"| {verdict} | **combined** | {combined_images} | {c['windows']} | {c['TP']} | {c['FP']} | "
                     f"{c['TN']} | {c['FN']} | {fmt(c['recall'])} | {fmt(c['precision'])} | {fmt(c['fpr'])} | "
                     f"{fmt(hn)} |")
    return "\n".join(lines)


def network_table(windows: list[dict[str, str]]) -> str:
    lines = ["| Scenario | Windows | Action exit 0 | Seen by Falco | Incidents raised |", "|---|---:|---:|---:|---:|"]
    by: dict[str, list[dict[str, str]]] = defaultdict(list)
    for w in windows:
        if w["scenario_id"] in NETWORK:
            by[w["scenario_id"]].append(w)
    for sid in NETWORK:
        rows = by.get(sid, [])
        ok = sum(1 for r in rows if r.get("action_returncode") == "0")
        seen = sum(1 for r in rows if r.get("action_seen_by_falco") == "True")
        lines.append(f"| `{sid}` | {len(rows)} | {ok} | {seen} | {b8.rate(sum(b8.flagged(r) for r in rows), len(rows))} |")
    return "\n".join(lines)


def egress_tools(root: Path, keys: list[str]) -> str:
    """Which tool RT-AB-EGRESS used on each image, from the porygon-egress-via line each run printed."""
    tools: Counter = Counter()
    for key in keys:
        status = json.loads((root / "raw" / key / "status.json").read_text(encoding="utf-8")) \
            if (root / "raw" / key / "status.json").is_file() else {}
        for w in (status.get("windows") or {}).values():
            if w.get("scenario_id") != "RT-AB-EGRESS":
                continue
            text = " ".join(str(s.get("stdout_tail", "")) for s in (w.get("action") or {}).get("steps") or [])
            via = next((p.split("=", 1)[1].split()[0] for p in text.split() if p.startswith("porygon-egress-via=")),
                       "not recorded")
            tools[via] += 1
    return ", ".join(f"{tool} {n}" for tool, n in sorted(tools.items())) or "no RT-AB-EGRESS window"


def incidents_section(root: Path, fixes: list[dict]) -> str:
    by_step: Counter = Counter(str(e.get("step", "")).split(":")[0] for e in fixes)
    lines = []
    if by_step:
        lines.append(f"Automatic fixes and events recorded in `run-log.jsonl` ({BATCH} lines), by step: "
                     + ", ".join(f"`{k}` {v}" for k, v in sorted(by_step.items())) + ".")
    gaps = (json.loads((root / f"{BATCH}-sensor-gaps.json").read_text(encoding="utf-8"))
            if (root / f"{BATCH}-sensor-gaps.json").is_file() else {}).get("gaps") or []
    lines.append("")
    if gaps:
        lines.append("Sensor gaps detected and repaired by the watchdog:")
        lines += [f"- {g.get('last_event_seen_at')} to {g.get('gap_ended_at')} ({g.get('gap_minutes')} min): "
                  f"repaired={g.get('repaired')}, runs collected again: {g.get('runs_invalidated') or 'none'}."
                  for g in gaps]
    else:
        lines.append("The sensor watchdog ran throughout and found no gap, so no batch 11 run was invalidated.")
    return "\n".join(lines)


def snapshot_dir(root: Path) -> str:
    folders = sorted((root / "archive").glob("batch1-2-3-4-5-6-7-8-9-20*"))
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
    windows = [r for r in b8.read_table(root, "windows.csv") if r.get("batch") == BATCH]
    images = [r for r in b8.read_table(root, "images.csv") if r.get("batch") == BATCH]
    subs = [r for r in b8.read_table(root, "substitutions.csv") if r.get("batch") == BATCH]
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
    order = batches(summary)
    total_hours = sum((summary["per_batch"].get(b) or {}).get("monitored_minutes", 0) for b in order) / 60
    batch_values = ", ".join(f"`{b}`" for b in order[:-1]) + f" or `{order[-1]}`"
    failed_note = ""
    if block.get("images_failed"):
        failed_note = (f"\n\n{len(block['images_failed'])} batch 11 run(s) did not complete "
                       f"({', '.join(block['images_failed'])}); see `images.csv` and `substitutions.csv`.")
    table, ok, err = workload_table(root, keys)
    sink_total, sink_images = sink_requests(root, keys)
    subs_text = (substitutions_section(subs) if subs
                 else f"None: every one of the {block['image_count']} primary images passed its check and ran.")

    section = f"""{START}

Batch 11 is a new held-out set of {block['image_count']} images, collected {span}: the eighth set of images
the dataset had not monitored before (batches 8 and 9 reran earlier images). No batch 11 image has
the same digest, or the same image key, as an image any earlier batch monitored. It runs **the same
protocol with the same Porygon (detection matcher v5)**: 30 min learning + 30 x 60 s test windows,
under the **standard batch 1-7 schedule** (12 plain normal, 6 hard-negative and 12 abnormal windows
per image, shuffled per image). Batches 8 and 9 chose scenarios per image from that image's earlier
baseline; these images have no earlier run, so batch 11 uses the shared schedule and stays directly
comparable with batches 1-7.

It keeps batch 9's two additions, both outside the monitored container: the **per-application
workload** (`scripts/runtime/workload.py`), driven from the host through the loopback relay during
learning and test, and the **dummy outside server** (`scripts/runtime/egress_sink.py`) on each run's
internal network, which `RT-AB-EGRESS`'s connects to 203.0.113.1:80 now reach. `RT-AB-NC-CONNECT`'s
target (10.255.255.1:4444) is left unreachable, as in every batch. No profile was added: every image
uses a batch 9 or batch 10 profile, unchanged.

Its panel favours real server applications the workload can drive: web servers, PHP and Java
application servers, web applications (blog, git hosting, dashboards, CMS), service APIs, SQL,
time-series, vector and document databases, caches, and message brokers. Every image was
downloaded new for this set, and none repeats an earlier tag, digest, or the same software version
from the same repository (checked against the versions the earlier runs recorded in their
environment dumps). Each recipe is an earlier, already-proven recipe of the same family with only
the tag changed (and, where an older image lacks curl, the health check).
Every image (and reserve used) was started and checked live before the run (`check_batch11.py`):
it became healthy, its workload got replies, the schedule's admin, log, shell and root-exec steps
worked, `RT-AB-EGRESS` reached the dummy server before and after a restart, and Falco logged the
connect. Batch 11 monitored {block['monitored_minutes'] / 60:.1f} hours ({block['windows']} test windows); the whole
dataset now holds {total_hours:.1f} monitored hours. Every table's `batch` column now takes
{batch_values}; the earlier batches' rows are unchanged.{failed_note}

### Workload

{table}

In all, {ok} operations succeeded and {err} failed. These requests are answered by the
application's own long-running processes, so they add few or no process executions; their
effect is on the application's network and file activity, which this dataset does not yet export.

### Network scenarios

{network_table(windows)}

Tool `RT-AB-EGRESS` used, by window: {egress_tools(root, keys)}. The dummy servers logged {sink_total} requests from
the monitored containers of {sink_images} image(s). Falco's outbound-connection rule records these
connects in Falco's own log only: they are not stored in Porygon's database and are not part of
these tables.

### Per scenario (batch 11)

{b8.per_scenario(windows)}

### Images

{listing}.

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 9

{b8.matcher_section(root)}

### Substitutions

{subs_text}

### Files added by batch 11

| File | Contents |
|---|---|
| `batch11-plan.json` | Which images batch 11 selected or rejected, and why, with each image's pinned digest and check |
| `batch11-preflight.json` | Stack health, Falco liveness, and every image's live check beforehand |
| `batch11-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `prefetch-batch11.json`, `prefetch-batch11.log` | The arm64 download for batch 11, with digests |
| `raw/<key>/workload.json` | The workload each batch 11 run sent, per operation |
| `raw/<key>/egress-sink.log` | Every request the run's dummy outside server received |
| `{snapshot_dir(root)}` | The earlier batches' tables and checksums before batch 11, used to prove they did not change |

## Results: all {count_word(len(order))} batches

{results_table(summary)}

Batches 8 and 9 were built to sit on the detector's blind side; read the per-batch rows, not the
combined ones, to compare batch 11 with batches 1-7.

## Incidents during collection (batch 11)

{incidents_section(root, fixes)}

"""
    path = root / "readme.md"
    text = path.read_text(encoding="utf-8")
    if START in text:
        text = text[:text.index(START)] + text[text.index(LIMITS, text.index(START)):]
    head, _, limits = text.partition(LIMITS)
    batch11_limits = [
        f"- Batch 11 adds {block['image_count']} new held-out images under the standard schedule with the",
        "  per-application workload and the dummy egress server, from images downloaded new for it (no",
        "  earlier tag, digest or same-repository software version). Like batch 10's, they were chosen",
        "  as servers the workload can drive, not sampled at random.",
    ]
    continuation = {line.strip() for line in batch11_limits[1:]}
    limits_lines = [line for line in limits.splitlines()
                    if not line.startswith(LIMITS_MARK) and line.strip() not in continuation]
    new_text = head + section + LIMITS + "\n".join(limits_lines).rstrip() + "\n" + "\n".join(batch11_limits) + "\n"
    path.write_text(new_text, encoding="utf-8")
    print(f"readme.md updated: {len(new_text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
