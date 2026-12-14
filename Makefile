SHELL := /bin/bash

.PHONY: init config build up down reset logs ps test verify verify-static verify-unit verify-live-safe verify-scanner-live verify-experiment-live verify-response-live experiment-smoke experiment-replay experiment-pilot experiment-validate experiment-confirmatory study review-package review-status review-apply dataset-day dataset-build dataset-validate dataset-prefetch runtime-cleanup runtime-prefetch runtime-venv runtime-up runtime-image runtime-all runtime-build runtime-batch2 runtime-batch4 runtime-batch5 runtime-batch6 runtime-batch7 runtime-batch8 runtime-snapshot runtime-check-recipe runtime-verify-batch1 runtime-verify-batches

init:
	@test -f .env || (cp .env.example .env && \
		python3 -c 'from functools import reduce; import os, secrets, sys; from pathlib import Path; p=Path(".env"); socket_gid=0 if sys.platform == "darwin" else os.stat("/var/run/docker.sock").st_gid; replacements={"replace-with-a-long-local-development-password":secrets.token_urlsafe(32),"replace-with-at-least-32-random-characters":secrets.token_urlsafe(48),"replace-with-a-different-32-character-random-token":secrets.token_urlsafe(48),"replace-with-docker-socket-gid":str(socket_gid)}; p.write_text(reduce(lambda value, item: value.replace(*item), replacements.items(), p.read_text(encoding="utf-8")), encoding="utf-8")' && \
		chmod 0600 .env && echo "Created .env with separate local credentials and the Docker socket group ID.")

config:
	docker compose config --quiet

build:
	docker compose build backend collector telemetry responder scanner

up:
	docker compose up --detach --build --wait

ps:
	docker compose ps

logs:
	docker compose logs --follow --tail=100

down:
	docker compose down

reset:
	docker compose down --volumes --remove-orphans

verify:
	./scripts/verify_all.sh all

verify-static:
	./scripts/verify_all.sh static

verify-unit:
	./scripts/verify_all.sh unit

verify-live-safe:
	./scripts/verify_all.sh live-safe

verify-scanner-live:
	./scripts/verify_all.sh scanner-live

# Non-disruptive real-container acceptance: pulls a pinned digest, exercises one
# disposable labelled container, and reconciles its telemetry end to end.
verify-experiment-live:
	./scripts/verify_all.sh experiment-live

# DISRUPTIVE: requires PORYGON_RESPONSE_EXECUTION_MODE=live in .env and may
# pause or stop the disposable containment target. It is never part of `make verify`.
verify-response-live:
	./scripts/verify_containment_response.sh

test: verify-unit

experiment-smoke:
	python3 -m experiments.run smoke

experiment-replay:
	@test -n "$(RUN_DIR)" || (echo "RUN_DIR is required" >&2; exit 2)
	python3 -m experiments.run replay "$(RUN_DIR)"

# Real containers pulled by immutable digest. Pilot evidence only: it may inform
# engineering and variance estimates, never a confirmatory or paper claim.
experiment-pilot:
	python3 -m experiments.run pilot $(PILOT_ARGS)

# One command for the whole pipeline: environment and protocol validation, real
# container collection, split assignment, profile/score/detect, storage accounting,
# and the results page. Resumable; every stage is recorded in a study manifest.
study:
	python3 -m experiments.run study $(STUDY_ARGS)

review-package:
	python3 scripts/review_gate.py prepare

review-status:
	python3 scripts/review_gate.py status

review-apply:
	python3 scripts/review_gate.py apply

experiment-validate:
	@test -n "$(RUN_DIR)" || (echo "RUN_DIR is required" >&2; exit 2)
	python3 experiments/validate_artifacts.py "$(RUN_DIR)"

experiment-confirmatory:
	python3 -m experiments.run confirmatory --protocol "$(or $(PROTOCOL),docs/research/research-protocol.md)"

# Daily vulnerability dataset (see scripts/dataset/). One command per collection day:
# starts the scanning services, scans the day's panel, exports, validates, then stops
# the services WITHOUT deleting volumes. Rerunning the same day retries only failures.
DATASET_SERVICES := postgres backend gateway collector scanner
# amd64 images are scanned under emulation on Apple silicon, and Java images need
# Trivy's Java DB; the default 900 s Trivy limit is too short for those.
DATASET_TRIVY_TIMEOUT := 3600

dataset-day:
	PORYGON_TRIVY_TIMEOUT_SECONDS=$(DATASET_TRIVY_TIMEOUT) docker compose up --detach --build --wait $(DATASET_SERVICES)
	python3 scripts/dataset/daily_scan.py $(if $(DATE),--date $(DATE)) || true
	python3 scripts/dataset/export_day.py $(if $(DATE),--date $(DATE))
	python3 scripts/dataset/validate.py $(if $(DATE),--date $(DATE),--date $$(date +%F))
	docker compose stop

# Optional, the night before: download the next day's images (Docker only, no Porygon).
# DATE defaults to tomorrow. Scanning day still re-pulls, so overnight changes are picked up.
dataset-prefetch:
	python3 scripts/dataset/prefetch.py $(if $(DATE),--date $(DATE))

dataset-validate:
	python3 scripts/dataset/validate.py

dataset-build:
	python3 scripts/dataset/build_dataset.py

# Runtime monitoring dataset (see scripts/runtime/). Native arm64 images, each run live
# for one hour through Falco -> Porygon. The responder service stays off.
RUNTIME_SERVICES := postgres backend gateway collector telemetry falco falco-events-init

runtime-cleanup:
	python3 scripts/runtime/cleanup_amd64.py

runtime-prefetch:
	python3 scripts/runtime/prefetch_arm64.py

# pg8000 drives postgres and paho-mqtt is kept available alongside the stdlib MQTT driver.
runtime-venv:
	test -x .venv/bin/python || python3 -m venv .venv
	.venv/bin/python -c 'import pymysql, pymongo, pika, pg8000' 2>/dev/null || \
		.venv/bin/pip install pymysql pymongo pika pg8000 paho-mqtt

runtime-up: runtime-venv
	docker compose up -d --build --wait $(RUNTIME_SERVICES)

runtime-image: runtime-up
	@test -n "$(IMAGE)" || (echo "IMAGE is required, e.g. make runtime-image IMAGE=redis" >&2; exit 2)
	caffeinate -i .venv/bin/python scripts/runtime/run_image.py $(IMAGE)

runtime-all: runtime-up
	caffeinate -i .venv/bin/python scripts/runtime/run_batch.py

runtime-build:
	python3 scripts/runtime/export.py
	python3 scripts/runtime/validate.py

# Batch 2 (held-out images): the whole unattended collection, detached so it
# survives the shell that starts it. Progress: datasets/runtime/logs/batch2-run.log.
runtime-batch2: runtime-up
	mkdir -p datasets/runtime/logs
	nohup caffeinate -i -s scripts/runtime/run_batch2.sh > datasets/runtime/logs/batch2-run.log 2>&1 &
	@echo "batch 2 started; follow datasets/runtime/logs/batch2-run.log"

# Batch 4 (third held-out set, 30 images): the whole unattended collection, detached.
# Progress: datasets/runtime/logs/batch4-run.log. The backend is NOT rebuilt: the run is
# judged by the same matcher and the same backend image as batches 1-3, and
# matcher_guard.py stops the batch if either has changed.
# runtime-venv, NOT runtime-up: runtime-up runs `docker compose up --build`, which would
# rebuild the backend from the working tree (now matcher v6) and replace the image that
# judged batches 1-3. run_batch4.sh brings the stack up itself with --no-build.
runtime-batch4: runtime-venv
	mkdir -p datasets/runtime/logs
	nohup caffeinate -i -s scripts/runtime/run_batch4.sh > datasets/runtime/logs/batch4-run.log 2>&1 &
	@echo "batch 4 started; follow datasets/runtime/logs/batch4-run.log"

# Batch 5 (fourth held-out set, 30 images): the whole unattended collection, detached.
# Progress: datasets/runtime/logs/batch5-run.log. The backend is NOT rebuilt: the run is
# judged by the same matcher and the same backend image as batches 1-4, so the five pool
# into one measurement, and matcher_guard.py stops the batch if either has changed.
# runtime-venv, NOT runtime-up: runtime-up runs `docker compose up --build`, which would
# rebuild the backend from the working tree (now the merged matcher) and replace the image
# that judged batches 1-4. run_batch5.sh brings the stack up itself with --no-build.
runtime-batch5: runtime-venv
	mkdir -p datasets/runtime/logs
	nohup caffeinate -i -s scripts/runtime/run_batch5.sh > datasets/runtime/logs/batch5-run.log 2>&1 &
	@echo "batch 5 started; follow datasets/runtime/logs/batch5-run.log"

# Batch 6: the same protocol and the same matcher v5 backend image, on a panel of
# deliberately old tags. runtime-venv, NOT runtime-up, for the same reason as batch 5:
# runtime-up runs `docker compose up --build` and would replace the backend image that
# judged batches 1-5. run_batch6.sh brings the stack up itself with --no-build.
runtime-batch6: runtime-venv
	mkdir -p datasets/runtime/logs
	nohup caffeinate -i -s scripts/runtime/run_batch6.sh > datasets/runtime/logs/batch6-run.log 2>&1 &
	@echo "batch 6 started; follow datasets/runtime/logs/batch6-run.log"

runtime-batch7: runtime-venv
	mkdir -p datasets/runtime/logs
	nohup caffeinate -i -s scripts/runtime/run_batch7.sh > datasets/runtime/logs/batch7-run.log 2>&1 &
	@echo "batch 7 started; follow datasets/runtime/logs/batch7-run.log"

# Batch 8 reruns 30 collected images with per-image scenarios; it needs
# datasets/runtime/batch8-scenario-plan.json (scripts/runtime/plan_scenarios_batch8.py).
runtime-batch8: runtime-venv
	mkdir -p datasets/runtime/logs
	nohup caffeinate -i -s scripts/runtime/run_batch8.sh > datasets/runtime/logs/batch8-run.log 2>&1 &
	@echo "batch 8 started; follow datasets/runtime/logs/batch8-run.log"

# Snapshot batches 1-3 before a new batch (run_batch4.sh does this itself).
runtime-snapshot:
	.venv/bin/python scripts/runtime/snapshot_batches.py --kept batch1 batch2 batch3

# Check a recipe (start, healthcheck, driver, admin, logs, restart) without collecting data.
runtime-check-recipe:
	@test -n "$(IMAGE)" || (echo "IMAGE is required, e.g. make runtime-check-recipe IMAGE=nginx" >&2; exit 2)
	.venv/bin/python scripts/runtime/check_recipe.py $(IMAGE)

# Confirm batch 1's rows and figures are identical to the pre-batch-2 snapshot.
runtime-verify-batch1:
	.venv/bin/python scripts/runtime/verify_batch1_unchanged.py

# Confirm batches 1-3 are identical to the pre-batch-4 snapshot. SNAPSHOT overrides the date.
runtime-verify-batches:
	.venv/bin/python scripts/runtime/verify_batches_unchanged.py --kept batch1 batch2 batch3 \
	  --snapshot $(or $(SNAPSHOT),datasets/runtime/archive/batch1-2-3-$(shell date -u +%Y-%m-%d))
