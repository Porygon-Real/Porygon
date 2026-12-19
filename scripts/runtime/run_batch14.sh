#!/bin/bash
# Collect batch 14 of the runtime monitoring dataset, unattended, start to finish.
#
# Batch 14 is a new held-out set: 30 images no earlier batch ran (BATCH14_ORDER in
# recipes.py, reserves in BATCH14_RESERVES), under the same protocol (30 min learning +
# 30 x 60 s windows) and the same detection matcher (v5), with batch 8's per-image
# scenario design made stronger: each image's 30 windows come from its own cell of
# batch14-scenario-plan.json (plan_scenarios_batch14.py, from a learning-only pass over
# the image, measure_batch14.py), checked live command by command beforehand
# (check_scenarios_batch14.py). It keeps batch 9's two additions outside the monitored
# container: the per-application workload driven from the host (workload.py,
# raw/<key>/workload.json) and the dummy outside server that the egress and exfiltration
# scenarios reach (egress_sink.py, raw/<key>/egress-sink.log). Steps:
#   0. pre-flight: the stack is healthy, the running backend reports matcher v5,
#      preflight_batch14.py passes (Falco events flow, disk, and every image is pulled,
#      pinned, passed check_batch14.py and has its planned commands checked live), and a
#      snapshot of every earlier batch (batches 1 to 13) is taken
#   1. the panel check (plan_batch14.py): each image is still the digest it was pulled
#      and checked as (no download here), not a repeat of an earlier batch, and any image
#      that cannot run is replaced by a checked reserve, recorded in substitutions.csv
#   2. start the sensor watchdog
#   3. run the batch 14 images, $PARALLEL at a time; the matcher is checked before every image
#   4. export every batch in one pass, update the readme, export again (the run log grows
#      after the first export), validate, and prove batches 1 to 13 did not change
#
# Porygon is never rebuilt, recreated or restarted here. If a service is down, the others
# are started with "docker compose up --no-build --no-recreate --no-deps" one service at
# a time, and the backend only with "docker start" of its existing container, so the
# backend that judged batches 1 to 13 is the one that judges batch 14. It never waits
# for a person: anything it cannot fix is written to datasets/runtime/NEEDS_ATTENTION.md.
# A failed pre-flight or matcher check stops collection.
#
#   nohup caffeinate -i -s scripts/runtime/run_batch14.sh > artifacts/runtime-batch14/batch14-run.log 2>&1 &

set -u
cd "$(dirname "$0")/../.." || exit 1
ROOT=$PWD
PY=$ROOT/.venv/bin/python
LOGS=$ROOT/datasets/runtime/logs
RUNTIME=$ROOT/datasets/runtime
mkdir -p "$LOGS"
# Logs written while export computes manifest.json live outside datasets/, so the
# manifest never covers a file that is still growing.
OUT=$ROOT/artifacts/runtime-batch14
mkdir -p "$OUT"
export PORYGON_RT_BATCH=batch14
export PORYGON_RT_REQUIRE_MATCHER=1
# Porygon's gateway answers 403 to /internal since Docker Desktop restarted on 2026-12-16 (it
# then loaded the setting a Dec 10 merge had put on disk). Porygon is left as it is: the
# dataset scripts reach the backend's internal API through api_bridge.py instead.
export PORYGON_RT_API_URL=http://127.0.0.1:18000
unset PORYGON_RT_RAW_ROOT PORYGON_RT_RUN_LOG
BACKEND_CONTAINER=porygon-backend-1
OTHER_SERVICES="gateway collector telemetry falco"
MAX_PASSES=${MAX_PASSES:-4}
PARALLEL=${PARALLEL:-4}

say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [batch14] $*"; }

log_fix() {  # step, failed, action, result
  "$PY" - "$1" "$2" "$3" "$4" <<'PYEOF'
import sys
sys.path.insert(0, "scripts/runtime")
from rt_common import log_event
log_event(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], batch="batch14")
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

ensure_bridge() {
  if ! "$PY" scripts/runtime/api_bridge.py status >/dev/null 2>&1; then
    "$PY" scripts/runtime/api_bridge.py start >>"$LOGS/batch14-stack.log" 2>&1
    log_fix bridge "API bridge not running" "started api_bridge.py" \
            "$("$PY" scripts/runtime/api_bridge.py status 2>&1 | tail -1)"
  fi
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
    say "runtime services not all healthy; starting stopped ones without recreating anything"
    docker compose up -d --no-build --no-recreate --no-deps --wait postgres >>"$LOGS/batch14-stack.log" 2>&1
    if [ "$(docker inspect -f '{{.State.Running}}' "$BACKEND_CONTAINER" 2>/dev/null)" != "true" ]; then
      docker start "$BACKEND_CONTAINER" >>"$LOGS/batch14-stack.log" 2>&1
      for _ in $(seq 1 30); do
        [ "$(docker inspect -f '{{.State.Health.Status}}' "$BACKEND_CONTAINER" 2>/dev/null)" = "healthy" ] && break
        sleep 10
      done
    fi
    for svc in $OTHER_SERVICES; do
      docker compose up -d --no-build --no-recreate --no-deps --wait "$svc" >>"$LOGS/batch14-stack.log" 2>&1
    done
    log_fix stack "runtime services not all healthy" \
            "started stopped services in place (compose --no-recreate --no-deps; backend by docker start)" \
            "$(docker compose ps --format '{{.Service}}:{{.Health}}' | tr '\n' ' ')"
  fi
}

incomplete() {
  "$PY" - <<'PYEOF'
import sys
sys.path.insert(0, "scripts/runtime")
from rt_common import RAW_ROOT, RUNTIME_ROOT, read_json
plan = read_json(RUNTIME_ROOT / "batch14-plan.json", {}) or {}
for key in plan.get("selected", []):
    if (read_json(RAW_ROOT / key / "status.json", {}) or {}).get("phase") != "complete":
        print(key)
PYEOF
}

say "=== pre-flight"
ensure_stack
ensure_bridge
if ! "$PY" scripts/runtime/matcher_guard.py --batch batch14 --when preflight >>"$LOGS/batch14-matcher.log" 2>&1; then
  say "the running backend does not report matcher v5; batch 14 is NOT run"
  log_fix matcher "pre-flight matcher check failed (see batch14-matcher-checks.jsonl)" \
          "did not start batch 14, as the plan requires" "stopped"
  attention "Batch 14 not started: the backend is not on matcher v5" \
"The pre-flight check read the detection matcher revision from the running backend and it was not
porygon.detection.matcher.v5 (details in batch14-matcher-checks.jsonl). Batch 14 must be judged by the
same matcher as batches 1 to 13, so nothing was collected. No file was changed.

### Proposed command(s)

\`\`\`bash
docker compose exec -T backend python -c \"import porygon_api.detection as d; print(d.MATCHER_REVISION)\"
\`\`\`"
  exit 1
fi
"$PY" -u scripts/runtime/preflight_batch14.py >>"$LOGS/batch14-preflight.log" 2>&1; rc=$?
say "pre-flight exit $rc (details in datasets/runtime/batch14-preflight.json)"
if [ "$rc" -ne 0 ]; then
  attention "Batch 14 not started: pre-flight found problems" \
            "See datasets/runtime/batch14-preflight.json (\"problems\") and logs/batch14-preflight.log."
  exit 1
fi

# The snapshot of every earlier batch must be taken before the first image writes
# anything; it is what the end-of-run unchanged check compares against. The batch list
# is read from summary.json, in numeric order, rather than written out here. An existing
# snapshot is never overwritten, so a resumed run keeps the one the batch started with.
KEPT=$("$PY" -c "import json; b=json.load(open('$RUNTIME/summary.json'))['per_batch']; print(' '.join(sorted((k for k in b if k != 'batch14'), key=lambda k: int(k[5:]))))")
if [ -z "$KEPT" ]; then say "FAIL cannot read the batch list from summary.json"; exit 1; fi
NUMS=$(printf '%s\n' $KEPT | LC_ALL=C sort | sed 's/batch//' | paste -sd- -)  # snapshot_batches.py names its folder in sorted() order
SNAPSHOT=$RUNTIME/archive/batch$NUMS-$(date -u +%Y-%m-%d)
EXISTING=$(ls -d "$RUNTIME"/archive/batch"$NUMS"-20* 2>/dev/null | tail -1)
if [ -n "$EXISTING" ]; then
  # A resumed run (possibly on a later UTC day) keeps the snapshot the batch started with.
  SNAPSHOT=$EXISTING
  say "snapshot already present: $SNAPSHOT"
else
  "$PY" -u scripts/runtime/snapshot_batches.py --kept $KEPT \
    >>"$LOGS/batch14-snapshot.log" 2>&1; rc=$?
  say "snapshot of $KEPT exit $rc ($SNAPSHOT)"
  # Batch 11's end-of-run check looked for a folder name the snapshot tool had not written;
  # the name is now proven here, before any image runs, rather than discovered at the end.
  if [ "$rc" -eq 0 ] && [ ! -f "$SNAPSHOT/images.csv" ]; then
    say "FAIL the snapshot was not written where the end-of-run check will look: $SNAPSHOT"
    rc=1
  fi
  if [ "$rc" -ne 0 ]; then
    attention "Could not snapshot the earlier batches" \
              "Tried to snapshot $KEPT. See logs/batch14-snapshot.log. Batch 14 did not start."
    exit 1
  fi
fi

say "=== 1/4 panel check (no download: each image must be the digest it was pulled and checked as)"
"$PY" -u scripts/runtime/plan_batch14.py >>"$LOGS/batch14-plan.log" 2>&1; rc=$?
say "panel check exit $rc ($(tail -1 "$LOGS/batch14-plan.log"))"
if [ "$rc" -ne 0 ]; then
  attention "Batch 14 not started: no panel image is usable" \
            "plan_batch14.py selected nothing. See logs/batch14-plan.log and batch14-plan.json."
  exit 1
fi

say "=== 2/4 sensor watchdog"
"$PY" -u scripts/runtime/watchdog_batch14.py >>"$LOGS/batch14-watchdog.log" 2>&1 &
WATCHDOG=$!
cleanup_watchdog() { kill "$WATCHDOG" 2>/dev/null; wait "$WATCHDOG" 2>/dev/null; }
trap cleanup_watchdog EXIT

say "=== 3/4 batch"
for pass in $(seq 1 "$MAX_PASSES"); do
  ensure_stack
  ensure_bridge
  if ! "$PY" scripts/runtime/plan_batch14.py >>"$LOGS/batch14-plan.log" 2>&1; then
    log_fix plan "plan_batch14.py selected no image" "see logs/batch14-plan.log" \
            "no further batch 14 image collected"
    attention "The batch 14 panel check selected nothing" "See logs/batch14-plan.log and batch14-plan.json."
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
  "$PY" -u scripts/runtime/run_batch.py --batch batch14 --parallel "$PARALLEL" $planned \
    >>"$LOGS/batch14-batch.log" 2>&1; rc=$?
  say "pass $pass finished with exit $rc"
  if [ -f "$RUNTIME/batch14-stop" ]; then
    say "batch14-stop is present; no further passes"
    break
  fi
done

say "=== stopping the watchdog"
cleanup_watchdog
trap - EXIT

say "=== final cleanup: batch 14 containers and networks only"
docker ps -a --filter "label=porygon.runtime" --format '{{.Names}}'"$(printf '\t')"'{{.Label "porygon.runtime"}}' \
  | awk -F'\t' '$2 ~ /^batch14/ {print $1}' | while read -r name; do
      docker rm --force "$name" >/dev/null 2>&1
      log_fix cleanup "leftover batch 14 container $name" "removed it by exact name and batch 14 label" "removed"
    done
docker network ls --filter "label=porygon.runtime" --format '{{.Name}}'"$(printf '\t')"'{{.Label "porygon.runtime"}}' \
  | awk -F'\t' '$2 ~ /^batch14/ {print $1}' | while read -r net; do
      docker network rm "$net" >/dev/null 2>&1
      log_fix cleanup "leftover batch 14 network $net" "removed it by exact name and batch 14 label" "removed"
    done

say "=== removing the API bridge (no API call follows)"
"$PY" scripts/runtime/api_bridge.py stop >>"$LOGS/batch14-stack.log" 2>&1

say "=== final matcher check"
"$PY" scripts/runtime/matcher_guard.py --batch batch14 --when end >>"$LOGS/batch14-matcher.log" 2>&1; rc=$?
say "final matcher check exit $rc"

say "=== 4/4 export, readme and validate"
"$PY" -u scripts/runtime/export.py >"$OUT/batch14-export.tmp" 2>&1; rc=$?
say "export exit $rc"
"$PY" -u scripts/runtime/update_readme_batch14.py >"$OUT/batch14-readme.tmp" 2>&1; rc=$?
say "readme exit $rc ($(tail -1 "$OUT/batch14-readme.tmp"))"
"$PY" -u scripts/runtime/export.py >>"$OUT/batch14-export.tmp" 2>&1; rc=$?
say "export (manifest refresh) exit $rc"
"$PY" -u scripts/runtime/validate.py >"$OUT/batch14-validate.tmp" 2>&1; rc=$?
say "validate exit $rc ($(tail -1 "$OUT/batch14-validate.tmp"))"
# shellcheck disable=SC2086
"$PY" -u scripts/runtime/verify_batches_unchanged.py --kept $KEPT \
  --snapshot "$SNAPSHOT" >"$OUT/batch14-verify-earlier.tmp" 2>&1; rc=$?
say "earlier batches ($KEPT) unchanged check exit $rc ($(tail -1 "$OUT/batch14-verify-earlier.tmp"))"
"$PY" -u scripts/runtime/verify_batch1_unchanged.py >"$OUT/batch14-verify1.tmp" 2>&1; rc=$?
say "batch 1 unchanged check exit $rc ($(tail -1 "$OUT/batch14-verify1.tmp"))"
"$PY" -u scripts/dataset/validate.py >"$OUT/batch14-dataset-validate.tmp" 2>&1; rc=$?
say "static dataset validate exit $rc ($(tail -1 "$OUT/batch14-dataset-validate.tmp"))"
say "=== done"
