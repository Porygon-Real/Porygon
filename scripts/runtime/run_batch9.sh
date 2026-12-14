#!/bin/bash
# Collect batch 9 of the runtime monitoring dataset, unattended, start to finish.
#
# Batch 9 adds no images: it reruns the batch 9 panel (as <key>-b9) with batch 9's
# per-image scenario plan, under the same protocol (30 min learning + 30 x 60 s windows)
# and the same detection matcher (v5). It adds two things, both outside the monitored
# container: a per-application workload driven from the host during learning and test
# (workload.py, recorded in raw/<key>/workload.json), and a dummy outside server on each
# run's internal network that the egress scenarios reach (egress_sink.py, recorded in
# raw/<key>/egress-sink.log). Steps:
#   0. pre-flight (incl. the scenario plan is current and every image passed
#      check_batch9.py), a check that the running backend reports matcher v5, and a
#      snapshot of every earlier batch (batches 1 to 8)
#   1. check every panel image is still the exact digest its earlier run recorded
#      (no download: a re-pulled image is not the image the plan was made for)
#   2. start the sensor watchdog
#   3. run the batch 9 images, $PARALLEL at a time; the matcher is checked before every image
#   4. export every batch in one pass, update the readme, validate, and
#      prove batches 1 to 8 did not change
#
# Porygon's images are never rebuilt here: services are only started from the
# images that already exist (--no-build), so the running backend stays the one
# that judged batches 1 to 8. It never waits for a person: anything it cannot fix
# is written to datasets/runtime/NEEDS_ATTENTION.md and the rest carries on. The
# one exception is a matcher check failing, which stops collection.
#
#   nohup caffeinate -i -s scripts/runtime/run_batch9.sh > artifacts/runtime-batch9/batch9-run.log 2>&1 &

set -u
cd "$(dirname "$0")/../.." || exit 1
ROOT=$PWD
PY=$ROOT/.venv/bin/python
LOGS=$ROOT/datasets/runtime/logs
RUNTIME=$ROOT/datasets/runtime
mkdir -p "$LOGS"
# Logs written while export computes manifest.json live outside datasets/, so the
# manifest never covers a file that is still growing.
OUT=$ROOT/artifacts/runtime-batch9
mkdir -p "$OUT"
export PORYGON_RT_BATCH=batch9
export PORYGON_RT_REQUIRE_MATCHER=1
unset PORYGON_RT_RAW_ROOT PORYGON_RT_RUN_LOG
SERVICES="postgres backend gateway collector telemetry falco falco-events-init"
MAX_PASSES=${MAX_PASSES:-4}
PARALLEL=${PARALLEL:-4}

say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [batch9] $*"; }

log_fix() {  # step, failed, action, result
  "$PY" - "$1" "$2" "$3" "$4" <<'PYEOF'
import sys
sys.path.insert(0, "scripts/runtime")
from rt_common import log_event
log_event(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], batch="batch9")
PYEOF
}

attention() {  # title, body
  { printf '\n## %s (%s)\n\n%s\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$2"; } >> "$RUNTIME/NEEDS_ATTENTION.md"
}

stack_healthy() {
  local bad
  bad=$(docker compose ps --format '{{.Service}} {{.State}} {{.Health}}' 2>/dev/null \
        | awk '$1 ~ /^(postgres|backend|gateway|collector|telemetry|falco)$/ && ($2 != "running" || ($3 != "" && $3 != "healthy"))')
  local count
  count=$(docker compose ps --format '{{.Service}}' 2>/dev/null | grep -cE '^(postgres|backend|gateway|collector|telemetry|falco)$')
  [ -z "$bad" ] && [ "$count" -eq 6 ]
}

ensure_stack() {
  if ! docker info >/dev/null 2>&1; then
    say "Docker is not responding; starting Docker Desktop"
    open -a Docker
    for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 10; done
    log_fix docker "docker info failed" "started Docker Desktop and waited for the daemon" \
            "$(docker info >/dev/null 2>&1 && echo ok || echo 'still unavailable')"
  fi
  if ! stack_healthy; then
    say "runtime services not all healthy; starting them from the existing images (no rebuild)"
    # shellcheck disable=SC2086
    docker compose up -d --no-build --wait $SERVICES >>"$LOGS/batch9-stack.log" 2>&1
    log_fix stack "runtime services not all healthy" "docker compose up -d --no-build --wait (no rebuild)" \
            "$(docker compose ps --format '{{.Service}}:{{.Health}}' | tr '\n' ' ')"
  fi
}

incomplete() {
  "$PY" - <<'PYEOF'
import sys
sys.path.insert(0, "scripts/runtime")
from rt_common import RAW_ROOT, RUNTIME_ROOT, read_json
plan = read_json(RUNTIME_ROOT / "batch9-plan.json", {}) or {}
for key in plan.get("selected", []):
    if (read_json(RAW_ROOT / key / "status.json", {}) or {}).get("phase") != "complete":
        print(key)
PYEOF
}

say "=== pre-flight"
ensure_stack
if ! "$PY" scripts/runtime/matcher_guard.py --batch batch9 --when preflight >>"$LOGS/batch9-matcher.log" 2>&1; then
  say "the running backend does not report matcher v5; batch 9 is NOT run"
  log_fix matcher "pre-flight matcher check failed (see batch9-matcher-checks.jsonl)" \
          "did not start batch 9, as the plan requires" "stopped"
  attention "Batch 9 not started: the backend is not on matcher v5" \
"The pre-flight check read the detection matcher revision from the running backend and it was not
porygon.detection.matcher.v5 (details in batch9-matcher-checks.jsonl). Batch 9 must be judged by the
same matcher as batches 1 to 8, so nothing was collected. No file was changed.

### Proposed command(s)

\`\`\`bash
docker compose exec -T backend python -c \"import porygon_api.detection as d; print(d.MATCHER_REVISION)\"
\`\`\`"
  exit 1
fi
"$PY" -u scripts/runtime/preflight_batch9.py >>"$LOGS/batch9-preflight.log" 2>&1; rc=$?
say "pre-flight exit $rc (details in datasets/runtime/batch9-preflight.json)"

# The snapshot of every earlier batch must be taken before the first image writes
# anything; it is what the end-of-run unchanged check compares against. The batch list
# is read from summary.json rather than written out here: a hard-coded list is how
# batch 4 would be left out of the check. An existing snapshot is never overwritten,
# so a resumed run keeps the one the batch started with.
KEPT=$("$PY" -c "import json; print(' '.join(sorted(json.load(open('$RUNTIME/summary.json'))['per_batch'])))")
if [ -z "$KEPT" ]; then say "FAIL cannot read the batch list from summary.json"; exit 1; fi
NUMS=$(printf '%s\n' $KEPT | sed 's/batch//' | paste -sd- -)
SNAPSHOT=$RUNTIME/archive/batch$NUMS-$(date -u +%Y-%m-%d)
if [ -d "$SNAPSHOT" ]; then
  say "snapshot already present: $SNAPSHOT"
else
  "$PY" -u scripts/runtime/snapshot_batches.py --kept $KEPT \
    >>"$LOGS/batch9-snapshot.log" 2>&1; rc=$?
  say "snapshot of $KEPT exit $rc ($SNAPSHOT)"
  if [ "$rc" -ne 0 ]; then
    attention "Could not snapshot the earlier batches" \
              "Tried to snapshot $KEPT. See logs/batch9-snapshot.log. Batch 9 did not start."
    exit 1
  fi
fi

say "=== 1/4 panel images (no download: digests must match the earlier runs)"
"$PY" -u scripts/runtime/plan_batch9.py >>"$LOGS/batch9-plan.log" 2>&1; rc=$?
say "panel check exit $rc ($(tail -1 "$LOGS/batch9-plan.log"))"
if [ "$rc" -ne 0 ]; then
  attention "Batch 9 not started: no panel image is usable" \
            "plan_batch9.py selected nothing. See logs/batch9-plan.log and batch9-plan.json."
  exit 1
fi

say "=== 2/4 sensor watchdog"
"$PY" -u scripts/runtime/watchdog_batch9.py >>"$LOGS/batch9-watchdog.log" 2>&1 &
WATCHDOG=$!
cleanup_watchdog() { kill "$WATCHDOG" 2>/dev/null; wait "$WATCHDOG" 2>/dev/null; }
trap cleanup_watchdog EXIT

say "=== 3/4 batch"
for pass in $(seq 1 "$MAX_PASSES"); do
  ensure_stack
  if ! "$PY" scripts/runtime/plan_batch9.py >>"$LOGS/batch9-plan.log" 2>&1; then
    log_fix plan "plan_batch9.py selected no image" "see logs/batch9-plan.log" \
            "no further batch 9 image collected"
    attention "The batch 9 panel check selected nothing" "See logs/batch9-plan.log and batch9-plan.json."
    break
  fi
  planned=$(incomplete)
  if [ -z "$planned" ]; then
    say "pass $pass: every planned image is complete"
    break
  fi
  # shellcheck disable=SC2086
  say "pass $pass: running $(echo $planned | wc -w | tr -d ' ') image(s): $(echo $planned | tr '\n' ' ')"
  # shellcheck disable=SC2086
  "$PY" -u scripts/runtime/run_batch.py --batch batch9 --parallel "$PARALLEL" $planned \
    >>"$LOGS/batch9-batch.log" 2>&1; rc=$?
  say "pass $pass finished with exit $rc"
  if [ -f "$RUNTIME/batch9-stop" ]; then
    say "batch9-stop is present; no further passes"
    break
  fi
done

say "=== stopping the watchdog"
cleanup_watchdog
trap - EXIT

say "=== final cleanup: batch 9 containers and networks only"
docker ps -a --filter "label=porygon.runtime" --format '{{.Names}}'"$(printf '\t')"'{{.Label "porygon.runtime"}}' \
  | awk -F'\t' '$2 ~ /^batch9/ {print $1}' | while read -r name; do
      docker rm --force "$name" >/dev/null 2>&1
      log_fix cleanup "leftover batch 9 container $name" "removed it by exact name and batch 9 label" "removed"
    done
docker network ls --filter "label=porygon.runtime" --format '{{.Name}}'"$(printf '\t')"'{{.Label "porygon.runtime"}}' \
  | awk -F'\t' '$2 ~ /^batch9/ {print $1}' | while read -r net; do
      docker network rm "$net" >/dev/null 2>&1
      log_fix cleanup "leftover batch 9 network $net" "removed it by exact name and batch 9 label" "removed"
    done

say "=== final matcher check"
"$PY" scripts/runtime/matcher_guard.py --batch batch9 --when end >>"$LOGS/batch9-matcher.log" 2>&1; rc=$?
say "final matcher check exit $rc"

say "=== 4/4 export, readme and validate"
"$PY" -u scripts/runtime/export.py >"$OUT/batch9-export.tmp" 2>&1; rc=$?
say "export exit $rc"
"$PY" -u scripts/runtime/update_readme_batch9.py >"$OUT/batch9-readme.tmp" 2>&1; rc=$?
say "readme exit $rc ($(tail -1 "$OUT/batch9-readme.tmp"))"
"$PY" -u scripts/runtime/export.py >>"$OUT/batch9-export.tmp" 2>&1; rc=$?
say "export (manifest refresh) exit $rc"
"$PY" -u scripts/runtime/validate.py >"$OUT/batch9-validate.tmp" 2>&1; rc=$?
say "validate exit $rc ($(tail -1 "$OUT/batch9-validate.tmp"))"
"$PY" -u scripts/runtime/verify_batches_unchanged.py --kept $KEPT \
  --snapshot "$SNAPSHOT" >"$OUT/batch9-verify-earlier.tmp" 2>&1; rc=$?
say "earlier batches ($KEPT) unchanged check exit $rc ($(tail -1 "$OUT/batch9-verify-earlier.tmp"))"
"$PY" -u scripts/runtime/verify_batch1_unchanged.py >"$OUT/batch9-verify1.tmp" 2>&1; rc=$?
say "batch 1 unchanged check exit $rc ($(tail -1 "$OUT/batch9-verify1.tmp"))"
"$PY" -u scripts/dataset/validate.py >"$OUT/batch9-dataset-validate.tmp" 2>&1; rc=$?
say "static dataset validate exit $rc ($(tail -1 "$OUT/batch9-dataset-validate.tmp"))"
say "=== done"
