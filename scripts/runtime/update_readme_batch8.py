#!/usr/bin/env python3
"""Add batch 8's sections to datasets/runtime/readme.md, keeping every earlier batch's text.

Every figure comes from the exported tables (windows.csv, plan_windows-batch8.csv),
summary.json and the batch 8 records; nothing is typed in by hand. Re-running replaces
the batch 8 sections it added before. Run only this script for batch 8.

Batch 8 is not another held-out image set: it reruns 30 collected images with
per-image scenarios, so its headline is not a recall figure but the intent x novelty
table -- whether Porygon's verdict follows what the action was for, or only whether
its binary was already in the run's own baseline (plan_windows-batch8.csv,
all_in_run_baseline). That membership is measured per window against the baseline that
scored it, never assumed from the plan.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt_common import RUNTIME_ROOT  # noqa: E402
from update_readme_batch2 import count_word, fmt  # noqa: E402
from update_readme_batch7 import batches, results_table  # noqa: E402

BATCH = "batch8"
START = "## Batch 8 (scenario-varied rerun of 30 images)"
LIMITS = "## Limits"
LIMITS_MARK = "- Batch 8 reruns"
LOTL = ("RT-AB-LOTL-EGRESS", "RT-AB-LOTL-INTERP", "RT-AB-BUILTIN-EGRESS", "RT-AB-LOTL-RECON")
NOVEL = ("RT-HN-NOVEL-TOOL", "RT-HN-NOVEL-PKG-QUERY")


def read_table(root: Path, name: str) -> list[dict[str, str]]:
    path = root / name
    if not path.is_file():
        return []
    csv.field_size_limit(10**9)
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def flagged(row: dict[str, str]) -> bool:
    return row.get("porygon_verdict") == "abnormal"


def rate(hits: int, n: int) -> str:
    return f"{hits}/{n} ({hits / n:.2f})" if n else "0/0"


def two_by_two(windows: list[dict[str, str]], plans: dict[tuple[str, str], dict[str, str]]) -> str:
    """Incidents by intent (ground truth) x novelty (binary in the run's own baseline)."""
    cells: dict[tuple[str, str], list[bool]] = defaultdict(list)
    for w in windows:
        p = plans.get((w["image_key"], w["window_index"]))
        if p is None or p.get("all_in_run_baseline") in ("", None) or w.get("porygon_verdict") in ("", None):
            continue
        intent = "abnormal (LOTL)" if w["scenario_id"] in LOTL else "benign (novel tool)"
        novelty = "in the run's baseline" if p["all_in_run_baseline"] == "True" else "absent from it"
        cells[(intent, novelty)].append(flagged(w))
    lines = ["| Intent (ground truth) | Binary | Windows | Incidents raised |", "|---|---|---:|---:|"]
    for intent in ("abnormal (LOTL)", "benign (novel tool)"):
        for novelty in ("in the run's baseline", "absent from it"):
            hits = cells.get((intent, novelty), [])
            lines.append(f"| {intent} | {novelty} | {len(hits)} | {rate(sum(hits), len(hits))} |")
    return "\n".join(lines)


def per_scenario(windows: list[dict[str, str]]) -> str:
    by: dict[str, list[dict[str, str]]] = defaultdict(list)
    for w in windows:
        by[w["scenario_id"]].append(w)
    lines = ["| Scenario | Ground truth | Windows | Action exit 0 | Seen by Falco | Incidents raised |",
             "|---|---|---:|---:|---:|---:|"]
    for sid in sorted(by, key=lambda s: (by[s][0]["ground_truth"], s)):
        rows = by[sid]
        ok = sum(1 for r in rows if r.get("action_returncode") in ("0", ""))
        seen = sum(1 for r in rows if r.get("action_seen_by_falco") == "True")
        lines.append(f"| `{sid}` | {rows[0]['ground_truth']} | {len(rows)} | {ok} | {seen} | "
                     f"{rate(sum(flagged(r) for r in rows), len(rows))} |")
    return "\n".join(lines)


def by_provenance(windows: list[dict[str, str]], plans: dict[tuple[str, str], dict[str, str]]) -> str:
    """LOTL windows split by why their binary was in the baseline the plan was chosen from."""
    cells: dict[tuple[str, str], list[bool]] = defaultdict(list)
    for w in windows:
        p = plans.get((w["image_key"], w["window_index"]))
        if p is None or w["scenario_id"] not in LOTL or w.get("porygon_verdict") in ("", None):
            continue
        prov = p.get("provenance") or ("builtins only" if p.get("builtin_only") == "True" else "n/a")
        cells[(w["scenario_id"], prov)].append(flagged(w))
    lines = ["| LOTL scenario | Binary in the baseline because of | Windows | Incidents raised |",
             "|---|---|---:|---:|"]
    for (sid, prov) in sorted(cells):
        hits = cells[(sid, prov)]
        lines.append(f"| `{sid}` | {prov} | {len(hits)} | {rate(sum(hits), len(hits))} |")
    return "\n".join(lines)


def membership_drift(plans: dict[tuple[str, str], dict[str, str]]) -> str:
    """How often the run's own baseline disagreed with the plan's assumption."""
    lotl_absent = sum(1 for p in plans.values() if p["scenario_id"] in LOTL and p.get("all_in_run_baseline") == "False")
    novel_present = sum(1 for p in plans.values()
                        if p["scenario_id"] in NOVEL and p.get("all_in_run_baseline") == "True")
    lotl = sum(1 for p in plans.values() if p["scenario_id"] in LOTL)
    novel = sum(1 for p in plans.values() if p["scenario_id"] in NOVEL)
    return (f"The plan chose each binary from the image's earlier baseline; each batch 8 run learned its own. "
            f"Measured against the run's own baseline, {lotl_absent} of {lotl} LOTL windows used a binary that "
            f"run did not learn, and {novel_present} of {novel} novel-tool windows used one it did. The table "
            f"above is keyed on the measured membership, not the plan's.")


def matcher_section(root: Path) -> str:
    path = root / f"{BATCH}-matcher-checks.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] \
        if path.is_file() else []
    if not rows:
        return "No matcher checks were recorded."
    last_pre = max((i for i, r in enumerate(rows) if r.get("when") == "preflight"), default=0)
    earlier, run = rows[:last_pre], rows[last_pre:]
    ok = sum(1 for r in run if r.get("ok"))
    revisions = sorted({str(r.get("revision")) for r in run})
    images = sorted({(r.get("backend_image_id") or "")[:19] for r in run})
    started = sorted({str(r.get("backend_started_at")) for r in run})
    text = (f"{len(run)} checks (pre-flight, before every image, and at the end) read the matcher revision from "
            f"the running backend container: {ok} of {len(run)} passed. Revisions seen: "
            f"{', '.join(f'`{r}`' for r in revisions)}; backend image IDs seen: "
            f"{', '.join(f'`{i}`' for i in images)}. The backend container reported the same start time at every "
            f"check ({', '.join(started)}). Every check is in `{BATCH}-matcher-checks.jsonl`.")
    if earlier:
        text += (f" That file also holds {len(earlier)} checks from an abandoned earlier attempt; they cover no "
                 f"data in any table.")
    return text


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
        lines.append("The sensor watchdog ran throughout and found no gap, so no batch 8 run was invalidated.")
    if sorted((root / "raw-invalid").glob("NEEDS_ATTENTION-*.md")):
        lines += ["", "Problems that could not be fixed automatically are written up under "
                      "`raw-invalid/`, one file per incident."]
    return "\n".join(lines)


def piped_note(windows: list[dict[str, str]], plans: dict[tuple[str, str], dict[str, str]], root: Path) -> str:
    """Disclose binaries a command ran through a pipe beyond the plan's own, and what they triggered."""
    piped = {k: p for k, p in plans.items() if p.get("piped_helpers")}
    if not piped:
        return ""
    by_key = {(w["image_key"], w["window_index"]): w for w in windows}
    eligible: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for m in read_table(root, f"rule_matches-{BATCH}.csv"):
        if m.get("incident_eligible") == "True":
            eligible[(m["image_key"], m["window_index"])].append(m)
    helpers = sorted({h for p in piped.values() for h in p["piped_helpers"].split(";")})
    scenarios = sorted({p["scenario_id"] for p in piped.values()})
    absent = [k for k, p in piped.items() if not all(json.loads(p["piped_in_run_baseline"]).values())]
    present = [k for k in piped if k not in absent]
    def flagged_keys(keys: list[tuple[str, str]]) -> list[tuple[str, str]]:
        return [k for k in keys if k in by_key and flagged(by_key[k])]
    def from_helper(k: tuple[str, str]) -> bool:
        ms = eligible.get(k, [])
        # The executable is a full path on most images and a bare name on busybox ones (gitea).
        return bool(ms) and all(any(re.search(rf"(\s|/){re.escape(h)} executed", m["summary"]) for h in helpers)
                                for m in ms)
    hit_absent, hit_present = flagged_keys(absent), flagged_keys(present)
    explained = sum(from_helper(k) for k in hit_absent + hit_present)
    names = ", ".join(f"`{h}`" for h in helpers)
    text = (f"{len(piped)} windows ({', '.join(f'`{s}`' for s in scenarios)}) pipe their output through "
            f"{names} to keep it to one line. The plan cell names only the scenario's own binary, so that "
            f"pipe is an extra exec the harness added, and it is measured with the rest "
            f"(`piped_helpers`, `piped_in_run_baseline`). In {len(absent)} of {len(piped)} the run's baseline "
            f"did not hold it, so those windows count as \"absent\" above; {len(hit_absent)} of them raised an "
            f"incident. In the other {len(present)}, {len(hit_present)} did. {explained} of these "
            f"{len(hit_absent) + len(hit_present)} incidents came only from incident-eligible matches on {names} "
            f"itself (POR-DET-004, a non-shell executable absent from the baseline)")
    if explained == len(hit_absent) + len(hit_present):
        text += ", so none came from the scenario's own action."
    else:
        text += "."
    return text


def piped_pointer(plans: dict[tuple[str, str], dict[str, str]]) -> str:
    """Under the provenance table: its incidents for piped scenarios are the pipe's, not the action's."""
    scenarios = sorted({p["scenario_id"] for p in plans.values() if p.get("piped_helpers")})
    if not scenarios:
        return ""
    return (f"Provenance is the scenario's own binary. Incidents on {', '.join(f'`{s}`' for s in scenarios)} "
            f"come from the piped helper described under Intent x novelty, not from that binary.\n\n")


def snapshot_dir(root: Path) -> str:
    """The snapshot of batches 1-7 taken before batch 8, read from disk.

    Matched by its batch list rather than by sort order: a plain sort puts
    "batch1-2026-11-21" after "batch1-2-3-...", which named the wrong folder.
    """
    folders = sorted((root / "archive").glob("batch1-2-3-4-5-6-7-20*"))
    return f"archive/{folders[-1].name}/" if folders else "archive/<snapshot>/"


def main() -> int:
    global BATCH
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(RUNTIME_ROOT), help="dataset folder (default datasets/runtime)")
    parser.add_argument("--batch", default=BATCH, help=argparse.SUPPRESS)  # smoke tests use another name
    args = parser.parse_args()
    root = Path(args.root)
    BATCH = args.batch
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8")) if (root / "summary.json").is_file() \
        else {}
    block = (summary.get("per_batch") or {}).get(BATCH)
    if not block:
        print(f"summary.json has no {BATCH} block yet; run export.py first")
        return 2
    windows = [r for r in read_table(root, "windows.csv") if r.get("batch") == BATCH]
    plans = {(r["image_key"], r["window_index"]): r for r in read_table(root, f"plan_windows-{BATCH}.csv")}
    images = [r for r in read_table(root, "images.csv") if r.get("batch") == BATCH]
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
        failed_note = (f"\n\n{len(block['images_failed'])} batch 8 run(s) did not complete "
                       f"({', '.join(block['images_failed'])}); see `images.csv`.")
    sha = (plan_record.get("scenario_plan") or {}).get("sha256", "")

    section = f"""{START}

Batch 8 adds **no new images**. It reruns {block['image_count']} images that batches 1-7 already
collected, under the same protocol and **the same Porygon (detection matcher v5)**: 30 min
learning + 30 x 60 s test windows = 60 min per image, collected {span}. Each rerun is its own
image key, `<key>-b8`, so it has its own raw folder and window shuffle; `images.csv` joins it
to the earlier run through `image_tag` and `image_digest`, and before every run the local
image was checked to be the exact digest the earlier run recorded.

What changes is the scenarios. Batches 1-7 run the same script for a scenario on every
image; batch 8's are chosen per image from that image's measured baseline
(`batch8-scenario-plan.json`, sha256 `{sha[:16]}`), to put windows on both sides of the
one thing the detector keys on, executable novelty:

- **living-off-the-land (LOTL) abnormals** do something an attacker would do using only a
  binary already in the baseline: egress with the image's own net tool, recon with its own
  helpers, a credential read inside its own interpreter, or egress through a bash `/dev/tcp`
  builtin that executes no network tool at all;
- **novel-tool hard negatives** do something an operator would do (`ps`, `uname -a`, a package
  listing) using a binary the baseline does not hold.

Every image gets the same mix: 8 normal, 6 novel-tool hard negatives, 10 LOTL abnormals
(shared across the LOTL scenarios its baseline allows) and 6 abnormals reused from batches
1-7, so batch 8 stays comparable on shared labels. Ground truth was fixed before every test
phase, as in every batch. Batch 8 monitored {block['monitored_minutes'] / 60:.1f} hours
({block['windows']} test windows); the whole dataset now holds {total_hours:.1f} monitored hours.
Every table's `batch` column now takes {batch_values}.{not_run}{failed_note}

### Intent x novelty

{two_by_two(windows, plans)}

"Binary" is measured per window against the baseline that scored it (`plan_windows-batch8.csv`,
`all_in_run_baseline`). {membership_drift(plans)}

{piped_note(windows, plans, root)}

### Per scenario (batch 8)

{per_scenario(windows)}

The egress scenarios exit non-zero by design: their target (203.0.113.1, TEST-NET-3) is
unreachable from the internal network, and the connect attempt is the action, recorded in
each window's raw output. "Seen by Falco" is whether the action's own process appears in the
window's process events.

### LOTL by where the binary came from

{by_provenance(windows, plans)}

{piped_pointer(plans)}"health-probe" means the binary is in the baseline because the dataset's own Docker
`--health-cmd` ran it during learning (for example `pg_isready`, which runs `perl`); the
harness put it there, not the application. It is reported separately rather than excluded.

### Images

{listing}.

### Same Porygon as batches 1 to 7

{matcher_section(root)}

### Files added by batch 8

| File | Contents |
|---|---|
| `batch8-scenario-plan.json` | Every image's per-scenario command, binary and why that binary is in its baseline |
| `batch8-tool-inventory.json` | Which candidate tools each panel image ships, as its own user and PATH see them |
| `plan_windows-batch8.csv` | One row per plan-driven window: binary, provenance, and its membership in the run's own baseline |
| `batch8-plan.json` | The panel check: every image's digest against its earlier run, and any image not run |
| `batch8-preflight.json` | Stack health, Falco liveness, and that every planned command was run live beforehand |
| `batch8-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `{snapshot_dir(root)}` | The earlier batches' tables and checksums before batch 8, used to prove they did not change |

## Results: all {count_word(len(batches(summary)))} batches

{results_table(summary)}

The combined rows now include batch 8, whose windows were built to sit on the detector's
blind side; read the per-batch rows, not the combined ones, to compare batch 8 with 1-7.

## Incidents during collection (batch 8)

{incidents_section(root, fixes)}

"""
    path = root / "readme.md"
    text = path.read_text(encoding="utf-8")
    if START in text:
        text = text[:text.index(START)] + text[text.index(LIMITS, text.index(START)):]
    head, _, limits = text.partition(LIMITS)
    batch8_limits = [
        f"- Batch 8 reruns {block['image_count']} already-collected images with scenarios chosen per image, so",
        "  its windows are adversarial to the detector by construction; its recall and FPR are not",
        "  comparable with batches 1-7 and are reported apart from them. Its LOTL binaries were chosen",
        "  from earlier baselines and their membership in each run's own baseline is measured, not assumed.",
    ]
    limits_lines = [line for line in limits.splitlines()
                    if not line.startswith(LIMITS_MARK) and line.strip() not in {l.strip() for l in batch8_limits}
                    and not line.startswith("  its windows are adversarial to the detector by construction")
                    and not line.startswith("  comparable with batches 1-7 and are reported apart from them")
                    and not line.startswith("  from earlier baselines and their membership in each run's own")]
    new_text = head + section + LIMITS + "\n".join(limits_lines).rstrip() + "\n" + "\n".join(batch8_limits) + "\n"
    path.write_text(new_text, encoding="utf-8")
    print(f"readme.md updated: {len(new_text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
