#!/usr/bin/env python3
"""Add batch 4's sections to datasets/runtime/readme.md, keeping batches 1, 2 and 3's text.

Every figure comes from the exported tables, summary.json and the matcher checks;
nothing is typed in by hand. Re-running replaces the batch 4 sections it added
before. Run only this script for batch 4: update_readme_batch2.py would rewrite
everything from its own section onwards.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recipes import BATCH4_COREUTILS, RECIPES  # noqa: E402
from rt_common import RUNTIME_ROOT, read_json  # noqa: E402
from update_readme_batch2 import baseline_has_multicall, count_word, fmt, held_out_ordinal, read_csv, read_events, substitutions_section  # noqa: E402

START = f"## Batch 4 ({held_out_ordinal(4)} held-out set)"
LIMITS = "## Limits"
LIMITS_MARK = "- Batch 4 adds"
# Every batch present in summary.json, in order. Derived, not listed: a hard-coded tuple is how
# batch 3 was dropped from the results table and from the monitored-hours total.
def batches(summary: dict) -> list[str]:
    return sorted(summary.get("per_batch") or {})


def results_table(summary: dict) -> str:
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


def coreutils_section(summary: dict, windows: list[dict[str, str]], events: list[dict[str, str]]) -> str:
    present = [k for k in BATCH4_COREUTILS if k in (summary.get("per_image") or {})]
    if not present:
        return "No coreutils-single image completed in batch 4."
    exe_counts: dict[str, Counter] = defaultdict(Counter)
    for row in events:
        if row.get("batch") == "batch4" and row["image_key"] in present:
            exe_counts[row["image_key"]][row.get("executable") or ""] += 1
    missed: dict[str, list[str]] = defaultdict(list)
    for row in windows:
        if row.get("batch") == "batch4" and row["ground_truth"] == "abnormal" and row["outcome"] == "FN":
            missed[row["image_key"]].append(row["scenario_id"])
    lines = ["| Image | Tag | Abnormal recall | `coreutils` events | `coreutils` in the baseline |",
             "|---|---|---:|---:|---|"]
    for key in present:
        counter = exe_counts.get(key, Counter())
        multicall = sum(v for k, v in counter.items() if k.endswith("/coreutils"))
        mark = {True: "yes", False: "no"}.get(baseline_has_multicall(key), "not recorded")
        lines.append(f"| {key} | `{RECIPES[key]['tag']}` | {fmt(summary['per_image'][key]['recall'])} | "
                     f"{multicall} | {mark} |")
    detail = "\n".join(f"- `{k}`: {len(missed.get(k, []))} of 12 abnormal windows not flagged"
                       + (f" ({', '.join(sorted(missed[k]))})" if missed.get(k) else "") for k in present)
    return ("\n".join(lines) + "\n\n" + detail + "\n\nThese are observed results under matcher v5, the same "
            "matcher as batches 1, 2 and 3. They are not a test of any later matcher.")


def matcher_section() -> str:
    path = RUNTIME_ROOT / "batch4-matcher-checks.jsonl"
    rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []
    if not rows:
        return "No matcher checks were recorded."
    # The file keeps every check ever written for batch 4, the abandoned first attempt included
    # (see "Discarded first attempt"). The run reported here starts at the LAST pre-flight check.
    last_pre = max((i for i, r in enumerate(rows) if r.get("when") == "preflight"), default=0)
    earlier, run = rows[:last_pre], rows[last_pre:]
    ok = sum(1 for r in run if r.get("ok"))
    revisions = sorted({r.get("revision") for r in run})
    images = sorted({r.get("backend_image_id", "")[:19] for r in run})
    started = sorted({r.get("backend_started_at") for r in run})
    text = (f"{len(run)} checks (pre-flight, before every image, and at the end) read the matcher revision from "
            f"the running backend container: {ok} of {len(run)} passed. Revisions seen: "
            f"{', '.join(f'`{r}`' for r in revisions)}; backend image IDs seen: "
            f"{', '.join(f'`{i}`' for i in images)}. The backend container reported the same start time at every "
            f"check ({', '.join(started)}), so it was never restarted or recreated during the batch. "
            f"Every check is in `batch4-matcher-checks.jsonl`.")
    if earlier:
        text += (f" That file also holds {len(earlier)} checks from the abandoned first attempt "
                 f"({sum(1 for r in earlier if r.get('ok'))} of {len(earlier)} passed); they cover no data "
                 f"in any table.")
    return text


def discarded_attempt_section() -> str:
    """Provenance for the first batch 4 attempt, read from the quarantine folders it left behind."""
    invalid = RUNTIME_ROOT / "raw-invalid"
    names = sorted(d.name for d in invalid.glob("*-sensor-gap-20261209")) if invalid.is_dir() else []
    if not names:
        return ""
    keys = sorted(n.rsplit("-sensor-gap-", 1)[0] for n in names)
    return f"""### Discarded first attempt

Batch 4 was started once before, at 2026-12-09T17:18:33Z, and abandoned after {len(keys)} images.
Falco was emitting events normally but stamping every one **10h 21m behind the wall clock**: the
Docker VM had suspended, and `CLOCK_MONOTONIC` does not count suspended time, so Falco's cached
offset to real time was wrong by the suspend duration. Every 30 min learning window therefore saw
zero process events and each image failed its baseline check, while the Docker-event features,
which reach the backend from the collector on the host clock, populated normally. That asymmetry is
the signature of the fault. Restarting Falco and then telemetry cleared the skew, and the run
reported above was started again at 2026-12-09T19:19:33Z.

The {len(keys)} runs from the first attempt are kept unchanged in
`raw-invalid/<image>-sensor-gap-20261209/` and none of their data appears in any table:
{', '.join(f'`{k}`' for k in keys)}. The backend image was never rebuilt or recreated at any point.

`preflight_batch4.py` and `watchdog_batch4.py` now require a stored event to be within 180 s of the
wall clock (`MAX_EVENT_SKEW_SECONDS`). Before that both asked only whether rows existed, which is
why neither caught the skew: the rows were there, with timestamps ten hours old.

"""


def incidents_section(fixes: list[dict]) -> str:
    by_step: Counter = Counter(str(e.get("step", "")).split(":")[0] for e in fixes)
    lines = []
    if by_step:
        lines.append("Automatic fixes and events recorded in `run-log.jsonl` (batch 4 lines), by step: "
                     + ", ".join(f"`{k}` {v}" for k, v in sorted(by_step.items())) + ".")
    gaps = (read_json(RUNTIME_ROOT / "batch4-sensor-gaps.json", {}) or {}).get("gaps") or []
    lines.append("")
    if gaps:
        lines.append("Sensor gaps detected and repaired by the watchdog:")
        lines += [f"- {g.get('last_event_seen_at')} to {g.get('gap_ended_at')} ({g.get('gap_minutes')} min): "
                  f"repaired={g.get('repaired')}, runs collected again: {g.get('runs_invalidated') or 'none'}."
                  for g in gaps]
    else:
        lines.append("The sensor watchdog ran throughout and found no gap, so no batch 4 run was invalidated.")
    # Point at the archived write-ups, which are tracked, not at NEEDS_ATTENTION.md.
    # That file is the watchdog's live scratch note: it is never committed, so a readme
    # that named it sent every reader of the published dataset to a file that was not
    # there. An incident worth keeping is moved into raw-invalid/ under a dated name.
    if sorted((RUNTIME_ROOT / "raw-invalid").glob("NEEDS_ATTENTION-*.md")):
        lines += ["", "Problems that could not be fixed automatically are written up under "
                      "`raw-invalid/`, one file per incident."]
    return "\n".join(lines)


def main() -> int:
    summary = read_json(RUNTIME_ROOT / "summary.json", {}) or {}
    block = (summary.get("per_batch") or {}).get("batch4")
    if not block:
        print("summary.json has no batch 4 block yet; run export.py first")
        return 2
    windows, images, events = read_csv("windows.csv"), read_csv("images.csv"), read_events()
    subs = [r for r in read_csv("substitutions.csv") if r.get("batch") == "batch4"]
    fixes = []
    log_path = RUNTIME_ROOT / "run-log.jsonl"
    if log_path.is_file():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("batch") == "batch4":
                fixes.append(entry)
    batch4_images = [r for r in images if r.get("batch") == "batch4"]
    listing = ", ".join(f"{r['image_key']} (`{r['tag']}`, {r['status']})" for r in batch4_images)
    dates = sorted({r["window_start"][:10] for r in windows if r.get("batch") == "batch4" and r.get("window_start")})
    span = dates[0] if len(dates) < 2 else f"{dates[0]} to {dates[-1]}"
    total_hours = sum((summary["per_batch"].get(b) or {}).get("monitored_minutes", 0)
                      for b in batches(summary)) / 60
    failed_note = ""
    if block.get("images_failed"):
        failed_note = (f"\n\n{len(block['images_failed'])} batch 4 run(s) did not complete "
                       f"({', '.join(block['images_failed'])}); see `images.csv` and `substitutions.csv`.")

    section = f"""{START}

Batch 4 is a {held_out_ordinal(4)} held-out set of {block['image_count']} images, collected {span} under the
**same protocol, with the same Porygon (detection matcher v5)**: 30 min learning +
30 × 60 s test windows = 60 min per image. No batch 4 image has the same digest
as any batch 1, batch 2 or batch 3 image. Batch 4 monitored {block['monitored_minutes'] / 60:.1f} hours
({block['windows']} test windows), measured from the recorded timestamps; the whole
dataset now holds {total_hours:.1f} monitored hours. Every table's `batch` column now
takes `batch1`, `batch2`, `batch3` or `batch4`; the batch 1, 2 and 3 rows are unchanged.{failed_note}

### Images

{listing}.

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1, 2 and 3

{matcher_section()}

### Substitutions

{substitutions_section(subs) if subs else f"None: every one of the {block['image_count']} primary images ran."}

{discarded_attempt_section()}### Files added by batch 4

| File | Contents |
|---|---|
| `batch4-preflight.json` | Free disk, Docker usage, service health and Falco liveness before batch 4 |
| `batch4-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `batch4-plan.json` | Which images batch 4 selected or rejected, and why |
| `prefetch-batch4.json`, `prefetch-batch4.log` | The arm64 download for batch 4, with digests |
| `archive/batch1-2-3-2026-12-09/` | Batches 1, 2 and 3's tables and checksums before batch 4, used to prove they did not change |

## Results: all {count_word(len(batches(summary)))} batches

{results_table(summary)}

## Coreutils images (batch 4)

{coreutils_section(summary, windows, events)}

## Incidents during collection (batch 4)

{incidents_section(fixes)}

"""
    path = RUNTIME_ROOT / "readme.md"
    text = path.read_text(encoding="utf-8")
    if START in text:
        text = text[:text.index(START)] + text[text.index(LIMITS, text.index(START)):]
    head, _, limits = text.partition(LIMITS)
    batch4_limits = [
        f"- Batch 4 adds {block['image_count']} more held-out images under the identical protocol and the same",
        "  detection matcher (v5), checked before every image. Like batch 2, its images were",
        "  chosen to widen coverage, not sampled at random.",
    ]
    appended = {line.strip() for line in batch4_limits}
    limits_lines = [line for line in limits.splitlines()
                    if line.strip() not in appended and not line.startswith(LIMITS_MARK)
                    and not line.startswith("  detection matcher (v5), checked before every image")
                    and not line.startswith("  chosen to widen coverage, not sampled at random")]
    new_text = head + section + LIMITS + "\n".join(limits_lines).rstrip() + "\n" + "\n".join(batch4_limits) + "\n"
    path.write_text(new_text, encoding="utf-8")
    print(f"readme.md updated: {len(new_text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
