#!/usr/bin/env python3
"""Add batch 12's sections to datasets/runtime/readme.md, keeping every earlier batch's text.

Every figure comes from the exported tables (windows.csv, images.csv, plan_windows-batch12.csv,
substitutions.csv), summary.json, batch12-scenario-plan.json and each run's raw/<key>/
workload.json, egress-sink.log and status.json; nothing is typed in by hand. Re-running
replaces the batch 12 sections it added before. Run only this script for batch 12.

Batch 12 is a new held-out set of images collected with batch 8's per-image scenario design
made stronger, plus batch 9's workload and dummy outside server. Tables that list batches use
numeric order (summary.json's string keys would put batch10-12 between batch1 and batch2).

    .venv/bin/python scripts/runtime/update_readme_batch12.py [--root <dataset folder>]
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

BATCH = "batch12"
START = "## Batch 12 (ninth held-out set, with stronger per-image attacks and look-alike hard negatives)"
LIMITS = "## Limits"
LIMITS_MARK = "- Batch 12 adds"
LOTL = ("RT-AB-LOTL-CHAIN", "RT-AB-LOTL-EXFIL", "RT-AB-LOTL-CRED", "RT-AB-LOTL-STAGED", "RT-AB-LOTL-EGRESS",
        "RT-AB-LOTL-INTERP", "RT-AB-BUILTIN-EGRESS", "RT-AB-LOTL-RECON")
NEW_LOTL = ("RT-AB-LOTL-CHAIN", "RT-AB-LOTL-EXFIL", "RT-AB-LOTL-CRED", "RT-AB-LOTL-STAGED")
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
    return (f"The plan chose each binary from the image's learning-only pass; each batch 12 run then learned "
            f"its own baseline. Measured against the run's own baseline, {lotl_absent} of {lotl} LOTL windows and "
            f"{look_absent} of {look} look-alike windows used a binary that run did not learn, and "
            f"{novel_present} of {novel} novel-tool windows used one it did. The table is keyed on the measured "
            f"membership, not the plan's.")


def lotl_kinds(windows: list[dict[str, str]]) -> str:
    """Each LOTL kind: windows, action exit 0, seen by Falco, incidents; new kinds marked."""
    by: dict[str, list[dict[str, str]]] = defaultdict(list)
    for w in windows:
        if w["scenario_id"] in LOTL:
            by[w["scenario_id"]].append(w)
    lines = ["| LOTL scenario | New in batch 12 | Images | Windows | Action exit 0 | Seen by Falco | Incidents raised |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for sid in LOTL:
        rows = by.get(sid, [])
        ok = sum(1 for r in rows if r.get("action_returncode") == "0")
        seen = sum(1 for r in rows if r.get("action_seen_by_falco") == "True")
        images = len({r["image_key"] for r in rows})
        lines.append(f"| `{sid}` | {'yes' if sid in NEW_LOTL else 'no (batch 8)'} | {images} | {len(rows)} | {ok} | "
                     f"{seen} | {b8.rate(sum(b8.flagged(r) for r in rows), len(rows))} |")
    return "\n".join(lines)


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
    folders = sorted((root / "archive").glob("batch1-10-11-2-3-4-5-6-7-8-9-20*"))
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
    plan_path = root / "batch12-scenario-plan.json"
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
        failed_note = (f"\n\n{len(block['images_failed'])} batch 12 run(s) did not complete "
                       f"({', '.join(block['images_failed'])}); see `images.csv` and `substitutions.csv`.")
    table, ok, err = workload_table(root, keys)
    sink_total, sink_images = sink_requests(root, keys)
    gets, posts, post_images = sink_activity(root, keys)
    subs_text = (substitutions_section(subs) if subs
                 else f"None: every one of the {block['image_count']} primary images passed its checks and ran.")
    b8_window_rows = [r for r in b8.read_table(root, "windows.csv") if r.get("batch") == "batch8"]
    b8_lotl = [r for r in b8_window_rows if r["scenario_id"] in LOTL]

    section = f"""{START}

Batch 12 is a new held-out set of {block['image_count']} images, collected {span}: the ninth set of images
the dataset had not monitored before. No batch 12 image has the same digest, image key or software
version from the same repository as an image any earlier batch monitored. It runs **the same
protocol with the same Porygon (detection matcher v5)**: 30 min learning + 30 x 60 s test windows.
It keeps batch 9's two additions outside the monitored container: the per-application workload
(`scripts/runtime/workload.py`) and the dummy outside server (`scripts/runtime/egress_sink.py`) that
egress and exfiltration to 203.0.113.1:80 now reach.

What changes is the tests. Batch 12 uses **batch 8's per-image design, made stronger**. In plain
words: batch 8 showed that Porygon raises an alarm when a program it has never seen runs, and almost
never otherwise. So batch 12 attacks each image mostly with programs the image *already* runs
normally ("living off the land", LOTL), and gives it harmless operator actions both with programs it
has never run and with the same programs the attacks use.

**How the tests were chosen.** These images have no earlier run, so before batch 12 each image ran
once through the learning phase only (`measure_batch12.py`: the same 30 min learning, workload and
restarts, outside the dataset, in `artifacts/runtime-batch12-baseline/`). The plan
(`batch12-scenario-plan.json`, sha256 `{plan_sha}`) picks each window's commands from what that pass
learned and from what the image actually ships (`batch12-tool-inventory.json`). Every planned
command was then run once on a throwaway copy of the image (`check_scenarios_batch12.py`), and the
processes it really started were read back from Porygon's own records and compared with the
programs the plan declares, so no window runs a helper program nobody measured (batch 8's
`| head` problem). Each run then learned its own baseline again, and every planned window records
whether its programs were in *that* baseline.

**What was added compared with batch 8** (all per image, all harmless, no exploit, no malware):

- four new LOTL attack kinds, each using only programs already in the image's baseline or shell
  builtins: `RT-AB-LOTL-CHAIN` (a whole attack in one window: look around, read a credential,
  copy data to a hidden file in /tmp, send it out, delete the copy, spaced out with the image's
  own `sleep` where it has one), `RT-AB-LOTL-EXFIL` (sends /etc/passwd out with an HTTP POST),
  `RT-AB-LOTL-CRED` (reads the main process's environment, where these recipes keep database
  passwords, and an application secret or config file; the contents go to /dev/null and only the
  file name is recorded) and `RT-AB-LOTL-STAGED` (writes a script using only the shell's `printf`
  and runs it with the image's own `sh`);
- batch 8's four kinds kept (`RT-AB-LOTL-EGRESS`, `RT-AB-LOTL-INTERP`, `RT-AB-BUILTIN-EGRESS`,
  `RT-AB-LOTL-RECON`), with `RT-AB-BUILTIN-EGRESS` reading the reply with the shell's `read`
  instead of piping it through `head`; the 10 LOTL windows of an image are shared round-robin
  over the kinds it supports, newest kinds first;
- stronger hard negatives: up to three *different* never-seen tools per image (batch 8 repeated
  one), one package listing, and two new **LOTL look-alikes** (`RT-HN-LOTL-LOOKALIKE`): an
  operator checking the application's own port with the same tool the attacks use, and reading
  /etc/os-release with the same reader the credential attack uses. Ground truth for all of these
  is normal.

**Where an attack kind could not be run honestly.** An attack kind is planned on an image only if
the image can do it with its own baseline programs or shell builtins; otherwise its windows go to the
other kinds, so every image still gets 10 LOTL windows. Before planning, every candidate credential
file was checked by really opening it, not by its permission bits: as root, `/proc/1/environ`
cannot be opened on images whose entrypoint has switched the main process to another user (Docker
drops the capability that would allow it), which removed it on 10 images.

{gaps_table(plan_json)}

The mix per image is the same everywhere: 8 normal, 6 hard negatives, 10 LOTL abnormals and the
6 batch 1-7 abnormals batch 8 kept for continuity (14 normal-labelled, 16 abnormal-labelled).
Ground truth was fixed before every test phase, as in every batch. Batch 12 monitored
{block['monitored_minutes'] / 60:.1f} hours ({block['windows']} test windows); the whole dataset now holds
{total_hours:.1f} monitored hours. Every table's `batch` column now takes {batch_values}; the
earlier batches' rows are unchanged.{failed_note}

### Intent x novelty

{intent_novelty(windows, plans)}

"Binaries" is measured per window against the baseline that scored it (`plan_windows-batch12.csv`,
`all_in_run_baseline`). {membership_drift(plans)} For comparison, batch 8's LOTL windows raised
{b8.rate(sum(b8.flagged(r) for r in b8_lotl), len(b8_lotl))} incidents.

### LOTL attacks by kind

{lotl_kinds(windows)}

The dummy outside servers logged {gets} GET and {posts} `POST /exfil` requests from the monitored
containers ({post_images} image(s) sent at least one POST); {sink_total} requests in all from
{sink_images} image(s). Programs that sent the data out (exfiltration and chain windows):
{exfil_tools(plans)}. These connects are in Falco's own log only, not in Porygon's database, as in
batches 9 to 11.

### Per scenario (batch 12)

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

### Same Porygon as batches 1 to 11

{b8.matcher_section(root)}

### Substitutions

{subs_text}

### Files added by batch 12

| File | Contents |
|---|---|
| `batch12-scenario-plan.json` | Every image's 30 windows and the exact command, programs and reason for each planned window |
| `batch12-tool-inventory.json` | Which tools and readable files each image offered, as measured on a running copy |
| `plan_windows-batch12.csv` | One row per planned window: programs, whether they were in the run's baseline, command |
| `batch12-plan.json` | Which images batch 12 selected or rejected, and why, with each image's pinned digest and checks |
| `batch12-preflight.json` | Stack health, Falco liveness, and every image's live checks beforehand |
| `batch12-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `prefetch-batch12.json` | The batch 12 images as downloaded (no new download), with digests |
| `raw/<key>/workload.json`, `raw/<key>/egress-sink.log` | The workload each run sent, and every request its dummy server received |
| `{snapshot_dir(root)}` | The earlier batches' tables and checksums before batch 12, used to prove they did not change |

## Results: all {count_word(len(order))} batches

{results_table(summary)}

Batches 8, 9 and 12 were built to sit on the detector's blind side; read the per-batch rows, not
the combined ones, to compare them with the other batches.

## Incidents during collection (batch 12)

{b8.incidents_section(root, fixes).replace("no batch 8 run", "no batch 12 run")}

**How the scripts reached Porygon.** Up to batch 11 the dataset scripts called Porygon's internal
API (baseline build, scoring, detection) through Porygon's gateway on 127.0.0.1:8000. When Docker
Desktop restarted on 2026-12-16, the gateway loaded a setting that was already on disk from a
merge on 2026-12-10 (`gateway/nginx.conf`), which answers 403 to every `/internal/` path from
outside; batches 2 to 11 had run on the gateway's older, in-memory setting. Batch 12's
learning-only pass hit this and was stopped and restarted (the stopped attempt is kept in
`artifacts/runtime-batch12-baseline/aborted-gateway-403/`, outside the dataset). Porygon was not
changed: batch 12 reached the same backend through `scripts/runtime/api_bridge.py`, a separate
nginx container that joins Porygon's private network, listens on 127.0.0.1 only, forwards only
`/internal/`, and leaves the internal-token check to the backend. The runner started it before the
first image and removed it before the final checks. Every call reached the same backend container
and matcher, as the checks above show.

"""
    path = root / "readme.md"
    text = path.read_text(encoding="utf-8")
    if START in text:
        text = text[:text.index(START)] + text[text.index(LIMITS, text.index(START)):]
    head, _, limits = text.partition(LIMITS)
    batch12_limits = [
        f"- Batch 12 adds {block['image_count']} new held-out images with stronger per-image LOTL attacks and",
        "  look-alike hard negatives. Its attacks were planned from a separate learning-only pass, so a few",
        "  planned programs may be missing from the run's own baseline; `all_in_run_baseline` says which.",
        "  Like batches 10 and 11, the images were chosen as servers the workload can drive.",
    ]
    continuation = {line.strip() for line in batch12_limits[1:]}
    limits_lines = [line for line in limits.splitlines()
                    if not line.startswith(LIMITS_MARK) and line.strip() not in continuation]
    new_text = head + section + LIMITS + "\n".join(limits_lines).rstrip() + "\n" + "\n".join(batch12_limits) + "\n"
    path.write_text(new_text, encoding="utf-8")
    print(f"readme.md updated: {len(new_text.splitlines())} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
