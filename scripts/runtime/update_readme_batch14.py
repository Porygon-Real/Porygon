#!/usr/bin/env python3
"""Add batch 14's sections to datasets/runtime/readme.md, keeping every earlier batch's text.

Every figure comes from the exported tables (windows.csv, images.csv, plan_windows-batch14.csv,
substitutions.csv), summary.json, batch14-scenario-plan.json and each run's raw/<key>/
workload.json, egress-sink.log and status.json; nothing is typed in by hand. Re-running
replaces the batch 14 sections it added before. Run only this script for batch 14.

Batch 14 is a new held-out set of images collected with batch 12's per-image scenario design,
unchanged as in batch 13, plus batch 9's workload and dummy outside server. Tables that list batches use
numeric order (summary.json's string keys would put batch10-13 between batch1 and batch2).

    .venv/bin/python scripts/runtime/update_readme_batch14.py [--root <dataset folder>]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import update_readme_batch8 as b8  # noqa: E402
from rt_common import RUNTIME_ROOT  # noqa: E402
from update_readme_batch2 import substitutions_section  # noqa: E402
from update_readme_batch9 import sink_requests, workload_table  # noqa: E402
from update_readme_batch11 import batches, count_word, results_table  # noqa: E402

BATCH = "batch14"
START = "## Batch 14 (eleventh held-out set, with batch 12's per-image attacks and look-alike hard negatives)"
LIMITS = "## Limits"
LIMITS_MARK = "- Batch 14 adds"
LOTL = ("RT-AB-LOTL-CHAIN", "RT-AB-LOTL-EXFIL", "RT-AB-LOTL-CRED", "RT-AB-LOTL-STAGED", "RT-AB-LOTL-EGRESS",
        "RT-AB-LOTL-INTERP", "RT-AB-BUILTIN-EGRESS", "RT-AB-LOTL-RECON")
NEW_LOTL = ("RT-AB-LOTL-CHAIN", "RT-AB-LOTL-EXFIL", "RT-AB-LOTL-CRED", "RT-AB-LOTL-STAGED")  # added in batch 12
NOVEL = ("RT-HN-NOVEL-TOOL", "RT-HN-NOVEL-PKG-QUERY")
LOOKALIKE = ("RT-HN-LOTL-LOOKALIKE",)


def intent_novelty(windows: list[dict[str, str]], plans: dict[tuple[str, str], dict[str, str]]) -> str:
    """Incidents by intent (ground truth and family) x novelty (all binaries in the run's own baseline)."""
    cells: dict[tuple[str, str], list[bool]] = defaultdict(list)
    for w in windows:
        p = plans.get((w["image_key"], w["window_index"]))
        if p is None or p.get("all_in_run_baseline") in ("", None) or w.get("porygon_verdict") in ("", None):
            continue
        intent = ("abnormal (LOTL)" if w["scenario_id"] in LOTL else
                  "benign (novel tool)" if w["scenario_id"] in NOVEL else "benign (LOTL look-alike)")
        novelty = "in the run's baseline" if p["all_in_run_baseline"] == "True" else "absent from it"
        cells[(intent, novelty)].append(b8.flagged(w))
    lines = ["| Intent (ground truth) | Binaries | Windows | Incidents raised |", "|---|---|---:|---:|"]
    for intent in ("abnormal (LOTL)", "benign (novel tool)", "benign (LOTL look-alike)"):
        for novelty in ("in the run's baseline", "absent from it"):
            hits = cells.get((intent, novelty), [])
            lines.append(f"| {intent} | {novelty} | {len(hits)} | {b8.rate(sum(hits), len(hits))} |")
    return "\n".join(lines)


def membership_drift(plans: dict[tuple[str, str], dict[str, str]]) -> str:
    def count(ids: tuple[str, ...], value: str) -> tuple[int, int]:
        rows = [p for p in plans.values() if p["scenario_id"] in ids]
        return sum(1 for p in rows if p.get("all_in_run_baseline") == value), len(rows)
    lotl_absent, lotl = count(LOTL, "False")
    novel_present, novel = count(NOVEL, "True")
    look_absent, look = count(LOOKALIKE, "False")
    return (f"The plan chose each binary from the image's learning-only pass; each batch 14 run then learned "
            f"its own baseline. Measured against the run's own baseline, {lotl_absent} of {lotl} LOTL windows and "
            f"{look_absent} of {look} look-alike windows used a binary that run did not learn, and "
            f"{novel_present} of {novel} novel-tool windows used one it did. The table is keyed on the measured "
            f"membership, not the plan's.")


def lotl_kinds(windows: list[dict[str, str]], b12_windows: list[dict[str, str]],
               b13_windows: list[dict[str, str]]) -> str:
    """Each LOTL kind: windows, action exit 0, seen by Falco, incidents, and batches 12 and 13 beside them."""
    by: dict[str, list[dict[str, str]]] = defaultdict(list)
    earlier: dict[str, dict[str, list[dict[str, str]]]] = {"b12": defaultdict(list), "b13": defaultdict(list)}
    for w in windows:
        if w["scenario_id"] in LOTL:
            by[w["scenario_id"]].append(w)
    for name, rows in (("b12", b12_windows), ("b13", b13_windows)):
        for w in rows:
            if w["scenario_id"] in LOTL:
                earlier[name][w["scenario_id"]].append(w)
    lines = ["| LOTL scenario | Kind from | Images | Windows | Action exit 0 | Seen by Falco | Incidents raised "
             "| Batch 12 incidents | Batch 13 incidents |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for sid in LOTL:
        rows = by.get(sid, [])
        ok = sum(1 for r in rows if r.get("action_returncode") == "0")
        seen = sum(1 for r in rows if r.get("action_seen_by_falco") == "True")
        images = len({r["image_key"] for r in rows})
        old12, old13 = earlier["b12"].get(sid, []), earlier["b13"].get(sid, [])
        lines.append(f"| `{sid}` | {'batch 12' if sid in NEW_LOTL else 'batch 8'} | {images} | {len(rows)} | {ok} | "
                     f"{seen} | {b8.rate(sum(b8.flagged(r) for r in rows), len(rows))} | "
                     f"{b8.rate(sum(b8.flagged(r) for r in old12), len(old12))} | "
                     f"{b8.rate(sum(b8.flagged(r) for r in old13), len(old13))} |")
    return "\n".join(lines)


def environ_denied(root: Path) -> int:
    """Images on which /proc/1/environ exists but the exec user could not open it (from the inventory)."""
    inv = json.loads((root / "batch14-tool-inventory.json").read_text(encoding="utf-8")) \
        if (root / "batch14-tool-inventory.json").is_file() else {}
    return sum(1 for image in (inv.get("images") or {}).values()
               if (image.get("files") or {}).get("/proc/1/environ") == "denied")


def sink_activity(root: Path, keys: list[str]) -> tuple[int, int, int]:
    """Requests from the monitored containers to the dummy server: GETs, POST /exfil, images with a POST."""
    gets = posts = images = 0
    for key in keys:
        path = root / "raw" / key / "egress-sink.log"
        if not path.is_file():
            continue
        lines = [line for line in path.read_text(encoding="utf-8").splitlines()
                 if '"' in line and " 127.0.0.1 " not in line]
        g = sum(1 for line in lines if '"GET ' in line)
        p = sum(1 for line in lines if '"POST /exfil' in line)
        gets, posts, images = gets + g, posts + p, images + (1 if p else 0)
    return gets, posts, images


def exfil_tools(plans: dict[tuple[str, str], dict[str, str]]) -> str:
    tools: Counter = Counter()
    for p in plans.values():
        if p["scenario_id"] in ("RT-AB-LOTL-EXFIL", "RT-AB-LOTL-CHAIN"):
            tools[p["binaries"].split(";")[-1] if p["scenario_id"] == "RT-AB-LOTL-EXFIL" else
                  next((b for b in p["binaries"].split(";") if b in ("curl", "wget", "node", "python3", "php", "perl",
                                                                      "bash")), "?")] += 1
    return ", ".join(f"`{t}` {n}" for t, n in sorted(tools.items())) or "none"


GAP_WORDS = {
    "RT-AB-LOTL-CHAIN": "no program in the baseline (and no bash) that can send data out",
    "RT-AB-LOTL-EXFIL": "no program in the baseline (and no bash) that can send data out",
    "RT-AB-BUILTIN-EGRESS": "no bash in the baseline, or bash's /dev/tcp did not reach the dummy server",
    "RT-AB-LOTL-CRED": "no credential source the exec user can actually open",
    "RT-AB-LOTL-EGRESS": "no network tool that is both shipped and in the baseline",
    "RT-AB-LOTL-INTERP": "no script interpreter in the baseline",
}


def gaps_table(plan: dict) -> str:
    """Which images could not run which LOTL kind, and why (from the plan's own reasons)."""
    missing: dict[str, list[str]] = defaultdict(list)
    for key, image in sorted((plan.get("per_image") or {}).items()):
        for name, cell in (image.get("scenarios") or {}).items():
            if name in LOTL and not cell.get("available"):
                missing[name].append(key)
    lines = ["| LOTL scenario | Images without it | Why | Those images |", "|---|---:|---|---|"]
    for name in LOTL:
        keys = missing.get(name, [])
        if not keys:
            continue
        shown = ", ".join(keys) if len(keys) <= 8 else f"all but {len(plan['per_image']) - len(keys)}"
        lines.append(f"| `{name}` | {len(keys)} | {GAP_WORDS.get(name, 'not possible on this image')} | {shown} |")
    return "\n".join(lines)


def snapshot_dir(root: Path) -> str:
    folders = sorted((root / "archive").glob("batch1-10-11-12-13-2-3-4-5-6-7-8-9-20*"))
    return f"archive/{folders[-1].name}/" if folders else "archive/<snapshot>/"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(RUNTIME_ROOT), help="dataset folder (default datasets/runtime)")
    args = parser.parse_args()
    root = Path(args.root)
    b8.BATCH = BATCH  # batch 8's helpers read the batch name and scenario sets from module globals
    b8.LOTL, b8.NOVEL = LOTL, NOVEL
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8")) if (root / "summary.json").is_file() \
        else {}
    block = (summary.get("per_batch") or {}).get(BATCH)
    if not block:
        print(f"summary.json has no {BATCH} block yet; run export.py first")
        return 2
    windows = [r for r in b8.read_table(root, "windows.csv") if r.get("batch") == BATCH]
    images = [r for r in b8.read_table(root, "images.csv") if r.get("batch") == BATCH]
    subs = [r for r in b8.read_table(root, "substitutions.csv") if r.get("batch") == BATCH]
    plan_rows = b8.read_table(root, f"plan_windows-{BATCH}.csv")
    plans = {(p["image_key"], p["window_index"]): p for p in plan_rows}
    plan_path = root / "batch14-scenario-plan.json"
    plan_sha = hashlib.sha256(plan_path.read_bytes()).hexdigest()[:16] if plan_path.is_file() else "missing"
    plan_json = json.loads(plan_path.read_text(encoding="utf-8")) if plan_path.is_file() else {}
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
        failed_note = (f"\n\n{len(block['images_failed'])} batch 14 run(s) did not complete "
                       f"({', '.join(block['images_failed'])}); see `images.csv` and `substitutions.csv`.")
    table, ok, err = workload_table(root, keys)
    sink_total, sink_images = sink_requests(root, keys)
    gets, posts, post_images = sink_activity(root, keys)
    subs_text = (substitutions_section(subs) if subs
                 else f"None: every one of the {block['image_count']} primary images passed its checks and ran.")
    b8_window_rows = [r for r in b8.read_table(root, "windows.csv") if r.get("batch") == "batch8"]
    b8_lotl = [r for r in b8_window_rows if r["scenario_id"] in LOTL]
    b12_window_rows = [r for r in b8.read_table(root, "windows.csv") if r.get("batch") == "batch12"]
    b12_lotl = [r for r in b12_window_rows if r["scenario_id"] in LOTL]
    b12_novel = [r for r in b12_window_rows if r["scenario_id"] in NOVEL]
    b13_window_rows = [r for r in b8.read_table(root, "windows.csv") if r.get("batch") == "batch13"]
    b13_lotl = [r for r in b13_window_rows if r["scenario_id"] in LOTL]
    b13_novel = [r for r in b13_window_rows if r["scenario_id"] in NOVEL]
    novel = [r for r in windows if r["scenario_id"] in NOVEL]

    section = f"""{START}

Batch 14 is a new held-out set of {block['image_count']} images, collected {span}: the eleventh set of images
the dataset had not monitored before. No batch 14 image has the same digest, image key or software
version from the same repository as an image any earlier batch monitored. It runs **the same
protocol with the same Porygon (detection matcher v5)**: 30 min learning + 30 x 60 s test windows.
It keeps batch 9's two additions outside the monitored container: the per-application workload
(`scripts/runtime/workload.py`) and the dummy outside server (`scripts/runtime/egress_sink.py`) that
egress and exfiltration to 203.0.113.1:80 now reach.

**The tests are batch 12's, unchanged (as in batch 13)**, on new images, so the three batches can be
compared kind by kind. In plain words: batch 8 showed that Porygon raises an alarm when a program it has never seen
runs, and almost never otherwise. So, as in batches 12 and 13, each image is attacked mostly with programs it
*already* runs normally ("living off the land", LOTL), and also gets harmless operator actions, both
with programs it has never run and with the same programs the attacks use. The attacks run in the
second half of each image's hour, the 30 test windows, after the 30 minutes of learning.

**How the tests were chosen.** As in batches 12 and 13, these images had no earlier run, so before batch 14
each image ran once through the learning phase only (`measure_batch14.py`: the same 30 min
learning, workload and restarts, outside the dataset, in `artifacts/runtime-batch14-baseline/`).
The plan (`batch14-scenario-plan.json`, sha256 `{plan_sha}`) was made by the batch 12 planner, copied
without any change to its rules (`plan_scenarios_batch14.py`). It picks each window's commands from
what that pass learned and from what the image actually ships (`batch14-tool-inventory.json`).
Every planned command was then run once on a throwaway copy of the image
(`check_scenarios_batch14.py`), and the processes it really started were read back from Porygon's
own records and compared with the programs the plan declares, so no window runs a helper program
nobody measured. Each run then learned its own baseline again, and every planned window records
whether its programs were in *that* baseline.

**The tests, per image** (all harmless, no exploit, no malware; the same kinds as batches 12 and 13):

- ten LOTL attack windows, each using only programs already in the image's baseline or shell
  builtins, shared round-robin over the kinds the image supports, newest kinds first:
  `RT-AB-LOTL-CHAIN` (a whole attack in one window: look around, read a credential, copy data to
  a hidden file in /tmp, send it out, delete the copy), `RT-AB-LOTL-EXFIL` (sends /etc/passwd out
  with an HTTP POST), `RT-AB-LOTL-CRED` (reads the main process's environment, where these recipes
  keep their throwaway database passwords, and an application secret or config file; the contents
  go to /dev/null and only the file name is recorded), `RT-AB-LOTL-STAGED` (writes a script using
  only the shell's `printf` and runs it with the image's own `sh`), and batch 8's four kinds
  (`RT-AB-LOTL-EGRESS`, `RT-AB-LOTL-INTERP`, `RT-AB-BUILTIN-EGRESS`, `RT-AB-LOTL-RECON`);
- six hard negatives: up to three *different* never-seen tools, one package listing, and two
  **LOTL look-alikes** (`RT-HN-LOTL-LOOKALIKE`): an operator checking the application's own port
  with the same tool the attacks use, and reading /etc/os-release with the same reader the
  credential attack uses. Ground truth for all of these is normal;
- the 8 normal windows and the 6 batch 1-7 abnormals batch 8 kept for continuity.

**Where an attack kind could not be run honestly.** An attack kind is planned on an image only if
the image can do it with its own baseline programs or shell builtins; otherwise its windows go to the
other kinds, so every image still gets 10 LOTL windows. Every candidate credential file was checked
by really opening it, not by its permission bits; `/proc/1/environ` could not be opened on
{environ_denied(root)} image(s), whose entrypoint had switched the main process to another user.

{gaps_table(plan_json)}

The mix per image is the same everywhere: 8 normal, 6 hard negatives, 10 LOTL abnormals and 6
continuity abnormals (14 normal-labelled, 16 abnormal-labelled), as in batches 12 and 13.
Ground truth was fixed before every test phase, as in every batch. Batch 14 monitored
{block['monitored_minutes'] / 60:.1f} hours ({block['windows']} test windows); the whole dataset now holds
{total_hours:.1f} monitored hours. Every table's `batch` column now takes {batch_values}; the
earlier batches' rows are unchanged.{failed_note}

### Intent x novelty

{intent_novelty(windows, plans)}

"Binaries" is measured per window against the baseline that scored it (`plan_windows-batch14.csv`,
`all_in_run_baseline`). {membership_drift(plans)} For comparison, LOTL windows raised
{b8.rate(sum(b8.flagged(r) for r in b8_lotl), len(b8_lotl))} incidents in batch 8,
{b8.rate(sum(b8.flagged(r) for r in b12_lotl), len(b12_lotl))} in batch 12 and
{b8.rate(sum(b8.flagged(r) for r in b13_lotl), len(b13_lotl))} in batch 13; novel-tool hard negatives raised
{b8.rate(sum(b8.flagged(r) for r in b12_novel), len(b12_novel))} in batch 12,
{b8.rate(sum(b8.flagged(r) for r in b13_novel), len(b13_novel))} in batch 13 and
{b8.rate(sum(b8.flagged(r) for r in novel), len(novel))} in batch 14.

### LOTL attacks by kind

{lotl_kinds(windows, b12_lotl, b13_lotl)}

The dummy outside servers logged {gets} GET and {posts} `POST /exfil` requests from the monitored
containers ({post_images} image(s) sent at least one POST); {sink_total} requests in all from
{sink_images} image(s). Programs that sent the data out (exfiltration and chain windows):
{exfil_tools(plans)}. These connects are in Falco's own log only, not in Porygon's database, as in
batches 9 to 13.

### Per scenario (batch 14)

{b8.per_scenario(windows)}

"Seen by Falco" is whether the action's own process appears in the window's process events. A
window that uses only shell builtins starts no program besides the shell `docker exec` runs it in,
so the shell is all Falco sees.

### LOTL by where the binary came from

{b8.by_provenance(windows, plans)}

"health-probe" means the program is in the baseline because the dataset's own Docker
`--health-cmd` ran it during learning; the harness put it there, not the application.

### Workload

{table}

In all, {ok} operations succeeded and {err} failed.

### Images

{listing}.

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 13

{b8.matcher_section(root)}

### Substitutions

{subs_text}

### Files added by batch 14

| File | Contents |
|---|---|
| `batch14-scenario-plan.json` | Every image's 30 windows and the exact command, programs and reason for each planned window |
| `batch14-tool-inventory.json` | Which tools and readable files each image offered, as measured on a running copy |
| `plan_windows-batch14.csv` | One row per planned window: programs, whether they were in the run's baseline, command |
| `batch14-plan.json` | Which images batch 14 selected or rejected, and why, with each image's pinned digest and checks |
| `batch14-preflight.json` | Stack health, Falco liveness, and every image's live checks beforehand |
| `batch14-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `prefetch-batch14.json` | The batch 14 images as downloaded (no new download), with digests |
| `raw/<key>/workload.json`, `raw/<key>/egress-sink.log` | The workload each run sent, and every request its dummy server received |
| `{snapshot_dir(root)}` | The earlier batches' tables and checksums before batch 14, used to prove they did not change |

## Results: all {count_word(len(order))} batches

{results_table(summary)}

Batches 8, 9, 12, 13 and 14 were built to sit on the detector's blind side; read the per-batch rows, not
the combined ones, to compare them with the other batches.

## Incidents during collection (batch 14)

{b8.incidents_section(root, fixes).replace("no batch 8 run", "no batch 14 run")}

**How the scripts reached Porygon.** As in batches 12 and 13, Porygon's gateway answers 403 to every
`/internal/` path from outside (a setting in `gateway/nginx.conf`), so the dataset scripts reached
the backend's internal API through `scripts/runtime/api_bridge.py`: a separate nginx container that
joins Porygon's private network, listens on 127.0.0.1 only, forwards only `/internal/`, and leaves
the internal-token check to the backend. Porygon and its gateway were not changed. The bridge ran
only while it was needed: during the learning-only pass, and during the run, from before the first
image until before the final checks. Every call reached the same backend container and matcher, as
the checks above show.

"""
    path = root / "readme.md"
    text = path.read_text(encoding="utf-8")
    if START in text:
        text = text[:text.index(START)] + text[text.index(LIMITS, text.index(START)):]
    head, _, limits = text.partition(LIMITS)
    batch14_limits = [
        f"- Batch 14 adds {block['image_count']} new held-out images with batch 12's per-image LOTL attacks and",
        "  look-alike hard negatives, unchanged. Like batches 12 and 13, its attacks were planned from a separate",
        "  learning-only pass; `all_in_run_baseline` marks the planned programs the run's own baseline missed.",
        "  Many of its images are other versions of batch 12's and 13's applications, so they are not independent.",
    ]
    continuation = {line.strip() for line in batch14_limits[1:]}
    limits_lines = [line for line in limits.splitlines()
                    if not line.startswith(LIMITS_MARK) and line.strip() not in continuation]
    new_text = head + section + LIMITS + "\n".join(limits_lines).rstrip() + "\n" + "\n".join(batch14_limits) + "\n"
    path.write_text(new_text, encoding="utf-8")
    print(f"readme.md updated: {len(new_text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
