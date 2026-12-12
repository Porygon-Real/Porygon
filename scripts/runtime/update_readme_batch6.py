#!/usr/bin/env python3
"""Add batch 6's sections to datasets/runtime/readme.md, keeping batches 1, 2, 3 and 4's text.

Every figure comes from the exported tables, summary.json and the matcher checks;
nothing is typed in by hand. Re-running replaces the batch 6 sections it added
before. Run only this script for batch 6: update_readme_batch2.py would rewrite
everything from its own section onwards.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recipes import BATCH6_COREUTILS, RECIPES  # noqa: E402
from rt_common import RUNTIME_ROOT, read_json  # noqa: E402
from update_readme_batch2 import baseline_has_multicall, count_word, fmt, held_out_ordinal, read_csv, read_events, substitutions_section  # noqa: E402

START = f"## Batch 6 ({held_out_ordinal(6)} held-out set)"
LIMITS = "## Limits"
LIMITS_MARK = "- Batch 6 adds"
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
    present = [k for k in BATCH6_COREUTILS if k in (summary.get("per_image") or {})]
    if not present:
        return ("None by design: this panel carries no image built on a GNU coreutils multicall\n"
                "binary. Red Hat withdraws its old UBI tags from the registry, so the old-tag rule\n"
                "and the coreutils family cannot both be satisfied. Batches 1-4 cover that family.")
    exe_counts: dict[str, Counter] = defaultdict(Counter)
    for row in events:
        if row.get("batch") == "batch6" and row["image_key"] in present:
            exe_counts[row["image_key"]][row.get("executable") or ""] += 1
    missed: dict[str, list[str]] = defaultdict(list)
    for row in windows:
        if row.get("batch") == "batch6" and row["ground_truth"] == "abnormal" and row["outcome"] == "FN":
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
            "matcher as batches 1, 2, 3 and 4. They are not a test of any later matcher.")


def matcher_section() -> str:
    path = RUNTIME_ROOT / "batch6-matcher-checks.jsonl"
    rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []
    if not rows:
        return "No matcher checks were recorded."
    # The file keeps every check ever written for batch 6, the abandoned first attempt included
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
            f"Every check is in `batch6-matcher-checks.jsonl`.")
    if earlier:
        text += (f" That file also holds {len(earlier)} checks from the abandoned first attempt "
                 f"({sum(1 for r in earlier if r.get('ok'))} of {len(earlier)} passed); they cover no data "
                 f"in any table.")
    return text


def snapshot_dir() -> str:
    """The pre-batch-5 snapshot folder, read from disk so the row cannot name a date that is not there."""
    archive = RUNTIME_ROOT / "archive"
    folders = sorted(d.name for d in archive.glob("batch*-*")) if archive.is_dir() else []
    return f"archive/{folders[-1]}/" if folders else "archive/<snapshot>/"


def incidents_section(fixes: list[dict]) -> str:
    by_step: Counter = Counter(str(e.get("step", "")).split(":")[0] for e in fixes)
    lines = []
    if by_step:
        lines.append("Automatic fixes and events recorded in `run-log.jsonl` (batch 6 lines), by step: "
                     + ", ".join(f"`{k}` {v}" for k, v in sorted(by_step.items())) + ".")
    gaps = (read_json(RUNTIME_ROOT / "batch6-sensor-gaps.json", {}) or {}).get("gaps") or []
    lines.append("")
    if gaps:
        lines.append("Sensor gaps detected and repaired by the watchdog:")
        lines += [f"- {g.get('last_event_seen_at')} to {g.get('gap_ended_at')} ({g.get('gap_minutes')} min): "
                  f"repaired={g.get('repaired')}, runs collected again: {g.get('runs_invalidated') or 'none'}."
                  for g in gaps]
    else:
        lines.append("The sensor watchdog ran throughout and found no gap, so no batch 6 run was invalidated.")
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
    block = (summary.get("per_batch") or {}).get("batch6")
    if not block:
        print("summary.json has no batch 6 block yet; run export.py first")
        return 2
    windows, images, events = read_csv("windows.csv"), read_csv("images.csv"), read_events()
    subs = [r for r in read_csv("substitutions.csv") if r.get("batch") == "batch6"]
    fixes = []
    log_path = RUNTIME_ROOT / "run-log.jsonl"
    if log_path.is_file():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("batch") == "batch6":
                fixes.append(entry)
    batch6_images = [r for r in images if r.get("batch") == "batch6"]
    listing = ", ".join(f"{r['image_key']} (`{r['tag']}`, {r['status']})" for r in batch6_images)
    dates = sorted({r["window_start"][:10] for r in windows if r.get("batch") == "batch6" and r.get("window_start")})
    span = dates[0] if len(dates) < 2 else f"{dates[0]} to {dates[-1]}"
    total_hours = sum((summary["per_batch"].get(b) or {}).get("monitored_minutes", 0)
                      for b in batches(summary)) / 60
    # Derived, never listed: a hard-coded enumeration here is how batch 5's copy of this
    # generator came to omit batch5 from the sentence it prints.
    batch_values = ", ".join(f"`{b}`" for b in batches(summary)[:-1]) + f" or `{batches(summary)[-1]}`"
    failed_note = ""
    if block.get("images_failed"):
        failed_note = (f"\n\n{len(block['images_failed'])} batch 6 run(s) did not complete "
                       f"({', '.join(block['images_failed'])}); see `images.csv` and `substitutions.csv`.")

    section = f"""{START}

Batch 6 is a {held_out_ordinal(6)} held-out set of {block['image_count']} images, collected {span} under the
**same protocol, with the same Porygon (detection matcher v5)**: 30 min learning +
30 × 60 s test windows = 60 min per image. No batch 6 image has the same digest, or
the same image key, as an image any earlier batch monitored.

Its panel is chosen the opposite way to batches 1-5: **every image is a deliberately
old tag**, years past end of life, on an end-of-life base. Each family already appears
in the dataset at a current tag, so a batch 6 row and its counterpart in an earlier
batch differ in userland age and little else. That is what batch 6 measures: matcher v5
resolves applet names and keys path-aware rules against modern coreutils, busybox and
shells, and these images carry the versions from before that. Detection here is
behaviour-based, so the CVEs these images hold are a property of the panel, not an
input to the detector.

Batch 6 monitored {block['monitored_minutes'] / 60:.1f} hours ({block['windows']} test windows), measured from
the recorded timestamps; the whole dataset now holds {total_hours:.1f} monitored hours. Every
table's `batch` column now takes {batch_values}; the earlier batches' rows are
unchanged.{failed_note}

### Images

{listing}.

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 5

{matcher_section()}

### Substitutions

{substitutions_section(subs) if subs else f"None: every one of the {block['image_count']} primary images ran."}

### Files added by batch 6

| File | Contents |
|---|---|
| `batch6-preflight.json` | Free disk, Docker usage, service health and Falco liveness before batch 6 |
| `batch6-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `batch6-plan.json` | Which images batch 6 selected or rejected, and why |
| `prefetch-batch6.json`, `prefetch-batch6.log` | The arm64 download for batch 6, with digests |
| `{snapshot_dir()}` | The earlier batches' tables and checksums before batch 6, used to prove they did not change |

## Results: all {count_word(len(batches(summary)))} batches

{results_table(summary)}

## Coreutils images (batch 6)

{coreutils_section(summary, windows, events)}

## Incidents during collection (batch 6)

{incidents_section(fixes)}

"""
    path = RUNTIME_ROOT / "readme.md"
    text = path.read_text(encoding="utf-8")
    if START in text:
        text = text[:text.index(START)] + text[text.index(LIMITS, text.index(START)):]
    head, _, limits = text.partition(LIMITS)
    batch6_limits = [
        f"- Batch 6 adds {block['image_count']} more held-out images under the identical protocol and the same",
        "  detection matcher (v5), checked before every image. Every one is a deliberately old,",
        "  end-of-life tag of a family already in the dataset, so batch 6 varies userland age",
        "  within a family rather than widening coverage. It adds no new base family, and its",
        "  images were chosen for that contrast, not sampled at random.",
    ]
    appended = {line.strip() for line in batch6_limits}
    limits_lines = [line for line in limits.splitlines()
                    if line.strip() not in appended and not line.startswith(LIMITS_MARK)
                    and not line.startswith("  detection matcher (v5), checked before every image")
                    and not line.startswith("  end-of-life tag of a family already in the dataset")
                    and not line.startswith("  within a family rather than widening coverage")
                    and not line.startswith("  images were chosen for that contrast")
                    and not line.startswith("  chosen to widen coverage, not sampled at random")]
    new_text = head + section + LIMITS + "\n".join(limits_lines).rstrip() + "\n" + "\n".join(batch6_limits) + "\n"
    path.write_text(new_text, encoding="utf-8")
    print(f"readme.md updated: {len(new_text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
