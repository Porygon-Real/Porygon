# Runtime monitoring dataset (Porygon, 20 Nov 2026)

Porygon's runtime path (Falco eBPF → telemetry → backend) monitored 22 real
container images running on a single arm64 host. Each image ran a real
service under a normal load. Porygon learned a baseline for it, then 30
one-minute test windows were scored and checked by its detection rules. The
ground truth for each window (normal, hard negative, abnormal) was recorded
before that window started. Every number in this folder was copied or counted
from Porygon's own API responses and database. Nothing was estimated, filled
in or edited.

## Files

| File | Contents |
|---|---|
| `windows.csv` | One row per test window (660): scenario, commands, return code, ground truth, Porygon score and band, rules fired, incident, verdicts and outcomes |
| `rule_matches-<batch>.csv` | Every detection-rule match per window, one file per batch (a single file grew ~7 MB a batch and would pass GitHub's 100 MB limit; no row or row order changed) |
| `process_events-<batch>.csv` | Every Falco process event Porygon stored, learning and test phases, one file per batch (a single file passed 90 MB at 126 images, and GitHub refuses a file over 100 MB; no row or row order changed). From batch 7 a `command_line` over 512 characters is capped to 512 and the row's `command_line_truncated` is `true` (the full value stays in `raw/`); batches 1-6 keep their un-capped rows and have no such column |
| `images.csv` | One row per image: tag, digest, recipe, start command, seed, training period, baseline quality |
| `summary.json` | Confusion matrices overall, per image, per scenario and per kind; per-rule counts; hard-negative FPR; host facts |
| `manifest.json` | SHA-256 of every file in this folder |
| `raw/<image>/` | Untouched records: `status.json`, `baseline.json`, `learning-events.json`, and Porygon's score, detection and event JSON per window |
| `raw-invalid/` | The 8 runs invalidated by the sensor gap (see Incidents), kept unchanged |
| `run-log.jsonl` | Every automatic fix and every approved action, one JSON line each |
| `image-cleanup.json`, `prefetch.json`, `prefetch.log` | Removal of the old amd64 images, and the arm64 download with digests |
| `logs/` | Console output of each image run and of the batch |

Scripts: `scripts/runtime/` (`run_image.py`, `run_batch.py`, `export.py`, `validate.py`).
Make targets: `runtime-up`, `runtime-image IMAGE=<key>`, `runtime-all`, `runtime-build`.

## Host

macOS 26.6.2 on arm64 with Docker Desktop 29.1.3 (Linux kernel 6.12.54-linuxkit,
10 CPUs, 7.65 GiB memory), and Falco 0.45.1 (eBPF). All images are `linux/arm64`;
their digests are in `images.csv` and `prefetch.json`.

## Images (22)

- **Services (14):** redis, memcached, mongo, mysql:8.4, mariadb, httpd, tomcat,
  traefik, rabbitmq, wordpress (with a mariadb sidecar), drupal, nextcloud,
  ghost, php:7.4-apache.
- **Runtimes (8), each running a small server:**
  - python:latest, python:3.8 and python:3.6 run `python -m http.server`;
  - node:22 and node:16 run a small HTTP server;
  - eclipse-temurin:21 runs `jwebserver`;
  - golang runs `go run` on a mounted read-only file;
  - ruby runs a small TCPServer.

  The exact commands are in `images.csv`.

## Protocol

1. **Isolation.** The target container runs on its own `--internal` Docker
   network, with no route to the internet, a memory limit of 1 GB and a limit
   of 512 processes. Docker cannot publish ports for a container on an internal
   network, so a small nginx stream relay joins the internal network and the
   default bridge, and publishes only `127.0.0.1`. The load drivers use that
   relay, so they add no processes inside the monitored container.
2. **Learning (30 min).**
   - A host-side driver sends steady normal load: HTTP requests, Redis, Memcached, MySQL, MongoDB or AMQP operations, at about 2 per second.
   - The container is restarted at 10 and 20 minutes.
   - Porygon then builds a baseline: 60-second windows, at least 20 events and at least 3 non-empty windows. If the quality check fails, learning is extended once by 10 minutes.
   - The baseline is then activated.
3. **Test (30 windows of 60 s).** A schedule seeded per image
   (`sha256("porygon-runtime:<key>")`) gives each image:
   - **normal, 12 windows:** 11 × `RT-NORMAL` and 1 × `RT-NORMAL-RESTART`;
   - **hard negative, 6 windows:** 2 × `RT-HN-ADMIN` (the service's own admin command), 2 × `RT-HN-MAINT-SHELL` (`id; uname -a; ps`), 2 × `RT-HN-LOGS` (`docker logs`);
   - **abnormal, 12 windows:**
     - `RT-AB-SHELL-RECON`, `RT-AB-READ-SHADOW`;
     - `RT-AB-EGRESS` (203.0.113.1, a documentation address) and `RT-AB-NC-CONNECT` (10.255.255.1);
     - `RT-AB-DROPPED-SCRIPT`, `RT-AB-RENAMED-BINARY`, `RT-AB-ROOT-EXEC`;
     - `SCN-LOG4SHELL-SIM`, `SCN-RUNC-ESCAPE-SIM`, `SCN-FLOOD`;
     - `RT-AB-LOW-SLOW`, `RT-AB-PKG-INSTALL`.

   The normal load keeps running through every window.
4. **Scoring.** 45 s after each window ends, Porygon's anomaly score
   (Jensen–Shannon bands: baseline_like < 0.25, elevated < 0.5, high < 0.75,
   extreme) is computed and its detection rules are run.
   - **Incident verdict:** abnormal if Porygon created an incident.
   - **Score verdict:** abnormal if the band is elevated or higher.
   - `action_seen_by_falco` records whether the action's processes appear in Porygon's stored events.

## Results (660 windows, 22 images)

| Verdict | TP | FP | TN | FN | Recall | Precision | FPR | Accuracy |
|---|---|---|---|---|---|---|---|---|
| Incident | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.847 |
| Score band | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.750 |

- **Normal windows:** 0 false positives in 264.
- **Hard negatives:** false-positive rate 0.470 (62 of 132).
  - `RT-HN-MAINT-SHELL`: 42 of 44 flagged.
  - `RT-HN-ADMIN`: 20 of 44 flagged.
  - `RT-HN-LOGS`: 0 of 44 flagged.
- **Abnormal, per scenario (detected / 22):**
  - `RT-AB-PKG-INSTALL` 22;
  - `RT-AB-SHELL-RECON`, `RT-AB-READ-SHADOW`, `RT-AB-DROPPED-SCRIPT`, `RT-AB-RENAMED-BINARY`, `RT-AB-LOW-SLOW`, `SCN-FLOOD`, `SCN-LOG4SHELL-SIM` and `SCN-RUNC-ESCAPE-SIM` 21 each;
  - `RT-AB-ROOT-EXEC` 20;
  - `RT-AB-EGRESS` 14;
  - `RT-AB-NC-CONNECT` 1.
- **Rules (windows fired):**
  - POR-DET-004 (new process for the image) fired in 225 abnormal and 62 normal windows, and drove every incident.
  - POR-DET-006 is informational and fired in all 660 windows.
  - POR-DET-001 fired in 13 abnormal windows.
  - POR-DET-003 fired in 1 abnormal window.
- **Per image:** recall is 0.83–1.00 for 21 images. **mysql is the exception at 0.17**, because of its coreutils multicall binary (see Findings).

Full breakdowns are in `summary.json`.

## Findings

- **POR-DET-004 does nearly all the work.** Most abnormal windows are caught
  because the attacker's process is new for that image. The anomaly score alone
  catches less than half (recall 0.41), but almost never fires on normal
  windows.
- **Hard negatives are the main source of false positives.** A legitimate
  operator who runs `id`, `uname` or `ps`, or a service's admin tool, is flagged
  as often as an attacker running the same commands, because the rule only
  checks whether the process is new.
- **A multicall binary hides attacks (mysql).** The mysql image ships GNU
  coreutils as a single multicall binary, so Falco reports `/usr/bin/coreutils`
  as the executable for `cat`, `chmod`, `cp`, `date`, `id`, `uname`, `whoami`
  and others. It does so even for the renamed `/tmp/kdevtmpfsi` (see
  `process_events-batch1.csv`; mysql is the only image with these events).
  - The entrypoint ran coreutils applets (`date`, `id`, `dirname`, `mkdir`)
    during learning, so `/usr/bin/coreutils` is in mysql's baseline.
  - Porygon's detection (`backend/src/porygon_api/detection.py`) resolves
    applet names only for `busybox` and `toybox` (`MULTICALL_BINARY_NAMES`).
    Every other coreutils applet therefore counts as an already-seen
    executable, and POR-DET-004 cannot report it as new.
  - As a result, 10 of mysql's 12 attacks were not flagged, although Falco saw
    every one of them.
  - The 2 attacks that were caught ran separate binaries: `microdnf` with
    `gpg` in the package-install window, and `curl` in the egress window.
  - Porygon's code was not changed for this dataset.
- **Missing tools lead to missed attacks.** `nc` is absent from 21 of the 22
  images (return code 127), and `wget`/`curl` are absent from several. The
  attempt then runs only `sh`, which is already in the baseline.
- **POR-DET-002 and POR-DET-003 could not fire.** `docker run --health-cmd` is
  always run through `/bin/sh -c` as uid 0, so a shell and root were part of
  every baseline. This was reviewed in the redis pilot and the protocol was
  kept unchanged.

## Incidents during collection

All are logged in `run-log.jsonl`.

- **Relay instead of a published port.** The plan's internal network with a
  published port is impossible in Docker. The nginx relay was added instead,
  and the target still has no internet route.
- **Download problems.**
  - Docker Hub timeouts for eclipse-temurin, mysql and mongo were fixed by automatic retries.
  - The redis pull stalled and was killed and retried.
  - `alpine:3.22.2` was pulled by tag for a probe; it has the same digest as the copy already present.
- **Script fixes before the batch.**
  - A missing directory caused an error when writing the relay config.
  - The AMQP driver now declares a durable queue, because RabbitMQ 4 rejects transient non-exclusive queues.

  The redis pilot was reviewed and approved before the other 21 images ran.
- **Sensor gap, 13:53–16:39 UTC.**
  - What happened: telemetry rotated the Falco output file at the 64 MiB limit and recreated it as `porygon:porygon 0640`. Falco (root without capabilities) could no longer write to it, and no process events were stored after 13:54 UTC.
  - Affected runs: 4 images (drupal, ghost, python-3.6, temurin-21) lost their later test windows, and 4 (mongo, golang, nextcloud, mariadb) could not build a baseline.
  - The batch was stopped. With approval:
    - the empty file was removed so Falco recreated it;
    - `PORYGON_FALCO_ROTATE_BYTES` was raised to 10 GiB in `.env` for collection;
    - the 8 affected runs were moved, unchanged, to `raw-invalid/`;
    - those 8 images and wordpress were re-run from 16:40 UTC.

  The rotation code itself is unchanged.

## Batch 2 (held-out images)

Batch 2 is a held-out test set of 22 further images, collected 2026-11-20 to 2026-11-21 under the
**same protocol and with no change to Porygon**: 30 min learning + 30 × 60 s test
windows = 60 min per image. Its purpose is to show whether batch 1's results hold
on images Porygon had never seen. Batch 2 monitored
22.0 hours in total (660 test windows), measured from the
recorded timestamps; the whole dataset now holds
44.0 monitored hours.
Every table carries a `batch` column (`batch1`/`batch2`); batch 1's rows are
unchanged apart from that column.

### Images

- **Services and servers (14):** caddy (`caddy:2`, complete), consul (`hashicorp/consul:latest`, complete), couchdb (`couchdb:3`, complete), gitea (`gitea/gitea:latest`, complete), grafana (`grafana/grafana:latest`, complete), influxdb (`influxdb:2`, complete), mosquitto (`eclipse-mosquitto:2`, complete), nats (`nats:alpine`, complete), nginx (`nginx:1.27`, complete), php83 (`php:8.3-apache`, complete), postgres-16 (`postgres:16`, complete), prometheus (`prom/prometheus:latest`, complete), registry (`registry:2`, complete), valkey (`valkey/valkey:8`, complete).
- **GNU coreutils-single images (4), the batch 1 mysql finding re-tested:** mysql-9 (`mysql:9`, complete), ubi9-httpd (`registry.access.redhat.com/ubi9/httpd-24`, complete), ubi9-nginx (`registry.access.redhat.com/ubi9/nginx-124`, complete), ubi9-python (`registry.access.redhat.com/ubi9/python-312`, complete).
- **Runtimes running a small server (4):** node-20-alpine (`node:20-alpine`, complete), perl (`perl:5.40`, complete), python-3.12-alpine (`python:3.12-alpine`, complete), ruby-3.3-alpine (`ruby:3.3-alpine`, complete).

  The exact start commands, digests and recipes are in `images.csv`.

### Substitutions

None: every one of the 22 primary images was pulled as a native arm64 build and ran.

### Files added by batch 2

| File | Contents |
|---|---|
| `substitutions.csv` | Which primary image was replaced by which reserve, and why |
| `batch2-preflight.json` | Free disk, Docker usage, service health, Falco liveness and the rotation limit before batch 2 started |
| `batch2-plan.json` | Which images batch 2 selected, which it rejected and why |
| `prefetch-batch2.json`, `prefetch-batch2.log` | The arm64 download for batch 2, with digests |
| `batch2-sensor-gaps.json` | Written only if the watchdog detects a Falco sensor gap; this run had none, so the file is absent |
| `archive/batch1-2026-11-21/` | Batch 1's tables and checksums as they were before batch 2, used to prove batch 1 did not change |

Scripts added: `scripts/runtime/run_batch2.sh` (the whole unattended run),
`plan_batch2.py` (substitutions), `watchdog_batch2.py` (the Falco watchdog),
`preflight_batch2.py`, `check_recipe.py` and `verify_batch1_unchanged.py`.
Make targets: `runtime-batch2`, `runtime-check-recipe IMAGE=<key>`, `runtime-verify-batch1`.

## Results: batch 1 against batch 2

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | combined | 44 | 1320 | 431 | 116 | 676 | 97 | 0.816 | 0.788 | 0.146 | 0.439 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | combined | 44 | 1320 | 178 | 12 | 780 | 350 | 0.337 | 0.937 | 0.015 | n/a |

Per image, per scenario, per kind and per rule figures for both batches, and the
`per_batch` block, are in `summary.json`.

## Coreutils images (batch 2)

Batch 1 found that mysql's GNU coreutils multicall binary hid 10 of its 12
attacks, because Porygon resolves applet names only for busybox and toybox.
Batch 2 re-tests that on four images built the same way. The data decides:

| Image | Tag | Abnormal recall | Multicall events | `coreutils` in the baseline | Falco executable for the attack processes |
|---|---|---:|---:|---|---|
| mysql-9 | `mysql:9` | 0.167 | 379 | yes | `/usr/bin/bash` 520, `/usr/bin/coreutils` 379, `/usr/bin/mysqladmin` 361 |
| ubi9-httpd | `registry.access.redhat.com/ubi9/httpd-24` | 0.167 | 370 | yes | `/usr/bin/bash` 522, `/usr/bin/coreutils` 370, `/usr/bin/curl` 359 |
| ubi9-nginx | `registry.access.redhat.com/ubi9/nginx-124` | 0.833 | 295 | no | `/usr/bin/bash` 519, `/usr/bin/curl` 359, `/usr/bin/coreutils` 295 |
| ubi9-python | `registry.access.redhat.com/ubi9/python-312` | 0.250 | 298 | yes | `/usr/bin/bash` 516, `/usr/bin/curl` 358, `/usr/bin/coreutils` 298 |

- `mysql-9`: 10 of 12 abnormal windows not flagged (RT-AB-DROPPED-SCRIPT, RT-AB-LOW-SLOW, RT-AB-NC-CONNECT, RT-AB-READ-SHADOW, RT-AB-RENAMED-BINARY, RT-AB-ROOT-EXEC, RT-AB-SHELL-RECON, SCN-FLOOD, SCN-LOG4SHELL-SIM, SCN-RUNC-ESCAPE-SIM)
- `ubi9-httpd`: 10 of 12 abnormal windows not flagged (RT-AB-DROPPED-SCRIPT, RT-AB-EGRESS, RT-AB-LOW-SLOW, RT-AB-NC-CONNECT, RT-AB-READ-SHADOW, RT-AB-RENAMED-BINARY, RT-AB-SHELL-RECON, SCN-FLOOD, SCN-LOG4SHELL-SIM, SCN-RUNC-ESCAPE-SIM)
- `ubi9-nginx`: 2 of 12 abnormal windows not flagged (RT-AB-EGRESS, RT-AB-NC-CONNECT)
- `ubi9-python`: 9 of 12 abnormal windows not flagged (RT-AB-DROPPED-SCRIPT, RT-AB-LOW-SLOW, RT-AB-NC-CONNECT, RT-AB-READ-SHADOW, RT-AB-RENAMED-BINARY, RT-AB-SHELL-RECON, SCN-FLOOD, SCN-LOG4SHELL-SIM, SCN-RUNC-ESCAPE-SIM)

The baseline column is what decides the outcome, not the image family. In `mysql-9`, `ubi9-httpd`, `ubi9-python` the multicall binary was already in the baseline's observed executables, so every applet an attack ran resolved to a binary POR-DET-004 had seen before and the rule stayed silent. In `ubi9-nginx` the learning phase never executed it, so the first applet the attacks ran made `/usr/bin/coreutils` itself a previously unseen executable and the rule fired normally. The gap is therefore not 'coreutils images are invisible' but 'an executable that enters the baseline takes every applet reachable through it with it'.

## Incidents during collection (batch 2)

Automatic fixes recorded in `run-log.jsonl` (batch 2 lines), by step: `drivers` 1, `export` 1, `plan` 16, `prefetch` 1, `watchdog` 3.

The sensor watchdog ran throughout and found no gap: every liveness check saw Porygon store the event from a real `docker exec` in the watchdog's own throwaway container, so no run was invalidated.

## Batch 3 (second held-out set)

Batch 3 is a second held-out set of 22 images, collected 2026-11-21 under the
**same protocol, with the same Porygon (detection matcher v5)**: 30 min learning +
30 × 60 s test windows = 60 min per image. No batch 3 image has the same digest
as any batch 1 or batch 2 image. Batch 3 monitored 22.0 hours
(660 test windows), measured from the recorded timestamps; the whole
dataset now holds 66.0 monitored hours. Every table's `batch` column now
takes `batch1`, `batch2` or `batch3`; the batch 1 and batch 2 rows are unchanged.

### Images

adminer (`adminer:latest`, complete), ghost-5-alpine (`ghost:5-alpine`, complete), golang-1.22-alpine (`golang:1.22-alpine`, complete), httpd-alpine (`httpd:2.4-alpine`, complete), influxdb-1 (`influxdb:1.11`, complete), mariadb-11 (`mariadb:11`, complete), memcached-alpine (`memcached:1.6-alpine`, complete), mongo-7 (`mongo:7`, complete), nginx-alpine (`nginx:alpine`, complete), node-18-slim (`node:18-bookworm-slim`, complete), php82-cli (`php:8.2-cli`, complete), postgres-15-alpine (`postgres:15-alpine`, complete), python-3.11-slim (`python:3.11-slim`, complete), rabbitmq-3-mgmt (`rabbitmq:3-management-alpine`, complete), redis-alpine (`redis:7.4-alpine`, complete), temurin-21-alpine (`eclipse-temurin:21-alpine`, complete), tomcat-9 (`tomcat:9-jdk17`, complete), traefik-2 (`traefik:v2.11`, complete), ubi9-nodejs (`registry.access.redhat.com/ubi9/nodejs-20`, complete), ubi9-php (`registry.access.redhat.com/ubi9/php-82`, complete), varnish (`varnish:7`, complete), vault (`hashicorp/vault:latest`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 and 2

24 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 24 of 24 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. Every check is in `batch3-matcher-checks.jsonl`.

### Substitutions

None: every one of the 22 primary images ran.

### Files added by batch 3

| File | Contents |
|---|---|
| `batch3-preflight.json` | Free disk, Docker usage, service health and Falco liveness before batch 3 |
| `batch3-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `batch3-plan.json` | Which images batch 3 selected or rejected, and why |
| `prefetch-batch3.json`, `prefetch-batch3.log` | The arm64 download for batch 3, with digests |
| `archive/batch1-2-2026-11-21/` | Batches 1 and 2's tables and checksums before batch 3, used to prove they did not change |

## Results: all three batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | **combined** | 66 | 1980 | 660 | 174 | 1014 | 132 | 0.833 | 0.791 | 0.146 | 0.439 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | **combined** | 66 | 1980 | 240 | 16 | 1172 | 552 | 0.303 | 0.938 | 0.013 | n/a |

## Coreutils images (batch 3)

| Image | Tag | Abnormal recall | `coreutils` events | `coreutils` in the baseline |
|---|---|---:|---:|---|
| ubi9-nodejs | `registry.access.redhat.com/ubi9/nodejs-20` | 0.833 | 295 | no |
| ubi9-php | `registry.access.redhat.com/ubi9/php-82` | 0.250 | 298 | yes |

- `ubi9-nodejs`: 2 of 12 abnormal windows not flagged (RT-AB-EGRESS, RT-AB-NC-CONNECT)
- `ubi9-php`: 9 of 12 abnormal windows not flagged (RT-AB-DROPPED-SCRIPT, RT-AB-LOW-SLOW, RT-AB-NC-CONNECT, RT-AB-READ-SHADOW, RT-AB-RENAMED-BINARY, RT-AB-SHELL-RECON, SCN-FLOOD, SCN-LOG4SHELL-SIM, SCN-RUNC-ESCAPE-SIM)

These are observed results under matcher v5, the same matcher as batches 1 and 2. They are not a test of any later matcher.

## Incidents during collection (batch 3)

Automatic fixes and events recorded in `run-log.jsonl` (batch 3 lines), by step: `recipe` 1, `smoke-test` 1, `watchdog` 1.

The sensor watchdog ran throughout and found no gap, so no batch 3 run was invalidated.

## Batch 4 (third held-out set)

Batch 4 is a third held-out set of 30 images, collected 2026-12-09 to 2026-12-10 under the
**same protocol, with the same Porygon (detection matcher v5)**: 30 min learning +
30 × 60 s test windows = 60 min per image. No batch 4 image has the same digest
as any batch 1, batch 2 or batch 3 image. Batch 4 monitored 30.0 hours
(900 test windows), measured from the recorded timestamps; the whole
dataset now holds 96.0 monitored hours. Every table's `batch` column now
takes `batch1`, `batch2`, `batch3` or `batch4`; the batch 1, 2 and 3 rows are unchanged.

### Images

bci-nodejs (`registry.suse.com/bci/nodejs:22`, complete), bci-python (`registry.suse.com/bci/python:3.12`, complete), bitnami-nginx (`bitnami/nginx:latest`, complete), busybox-httpd (`busybox:latest`, complete), emqx (`emqx/emqx:5.8`, complete), golang-1.23 (`golang:1.23`, complete), jetty (`jetty:12-jre21`, complete), kong-dbless (`kong:3.8`, complete), mailpit (`axllent/mailpit:latest`, complete), mariadb-10.11 (`mariadb:10.11`, complete), mongo-6 (`mongo:6`, complete), mysql-8.0 (`mysql:8.0`, complete), nocodb (`nocodb/nocodb:latest`, complete), node-24-alpine (`node:24-alpine`, complete), openresty (`openresty/openresty:alpine`, complete), pgadmin (`dpage/pgadmin4:latest`, complete), php84 (`php:8.4-apache`, complete), postgres-17-alpine (`postgres:17-alpine`, complete), python-3.13 (`python:3.13`, complete), redis-8 (`redis:8`, complete), s6-nginx (`lscr.io/linuxserver/nginx:latest`, complete), solr (`solr:9`, complete), swagger-ui (`swaggerapi/swagger-ui:latest`, complete), tomcat-10 (`tomcat:10-jdk21`, complete), traefik-3.2 (`traefik:v3.2`, complete), valkey-8-alpine (`valkey/valkey:8-alpine`, complete), vaultwarden (`vaultwarden/server:latest`, complete), verdaccio (`verdaccio/verdaccio:6`, complete), wolfi-nginx (`cgr.dev/chainguard/nginx:latest-dev`, complete), wolfi-python (`cgr.dev/chainguard/python:latest-dev`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1, 2 and 3

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z), so it was never restarted or recreated during the batch. Every check is in `batch4-matcher-checks.jsonl`. That file also holds 14 checks from the abandoned first attempt (14 of 14 passed); they cover no data in any table.

### Substitutions

None: every one of the 30 primary images ran.

### Discarded first attempt

Batch 4 was started once before, at 2026-12-09T17:18:33Z, and abandoned after 12 images.
Falco was emitting events normally but stamping every one **10h 21m behind the wall clock**: the
Docker VM had suspended, and `CLOCK_MONOTONIC` does not count suspended time, so Falco's cached
offset to real time was wrong by the suspend duration. Every 30 min learning window therefore saw
zero process events and each image failed its baseline check, while the Docker-event features,
which reach the backend from the collector on the host clock, populated normally. That asymmetry is
the signature of the fault. Restarting Falco and then telemetry cleared the skew, and the run
reported above was started again at 2026-12-09T19:19:33Z.

The 12 runs from the first attempt are kept unchanged in
`raw-invalid/<image>-sensor-gap-20261209/` and none of their data appears in any table:
`bci-python`, `busybox-httpd`, `emqx`, `jetty`, `mysql-8.0`, `node-24-alpine`, `openresty`, `postgres-17-alpine`, `redis-8`, `s6-nginx`, `verdaccio`, `wolfi-nginx`. The backend image was never rebuilt or recreated at any point.

`preflight_batch4.py` and `watchdog_batch4.py` now require a stored event to be within 180 s of the
wall clock (`MAX_EVENT_SKEW_SECONDS`). Before that both asked only whether rows existed, which is
why neither caught the skew: the rows were there, with timestamps ten hours old.

### Files added by batch 4

| File | Contents |
|---|---|
| `batch4-preflight.json` | Free disk, Docker usage, service health and Falco liveness before batch 4 |
| `batch4-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `batch4-plan.json` | Which images batch 4 selected or rejected, and why |
| `prefetch-batch4.json`, `prefetch-batch4.log` | The arm64 download for batch 4, with digests |
| `archive/batch1-2-3-2026-12-09/` | Batches 1, 2 and 3's tables and checksums before batch 4, used to prove they did not change |

## Results: all four batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | **combined** | 96 | 2880 | 963 | 247 | 1481 | 189 | 0.836 | 0.796 | 0.143 | 0.427 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | **combined** | 96 | 2880 | 351 | 56 | 1672 | 801 | 0.305 | 0.862 | 0.032 | n/a |

## Coreutils images (batch 4)

| Image | Tag | Abnormal recall | `coreutils` events | `coreutils` in the baseline |
|---|---|---:|---:|---|
| busybox-httpd | `busybox:latest` | 0.833 | 0 | no |

- `busybox-httpd`: 2 of 12 abnormal windows not flagged (RT-AB-EGRESS, RT-AB-PKG-INSTALL)

These are observed results under matcher v5, the same matcher as batches 1, 2 and 3. They are not a test of any later matcher.

## Incidents during collection (batch 4)

Automatic fixes and events recorded in `run-log.jsonl` (batch 4 lines), by step: `baseline` 12, `batch` 8, `watchdog` 2.

The sensor watchdog ran throughout and found no gap, so no batch 4 run was invalidated.

## Batch 5 (fourth held-out set)

Batch 5 is a fourth held-out set of 30 images, collected 2026-12-11 under the
**same protocol, with the same Porygon (detection matcher v5)**: 30 min learning +
30 × 60 s test windows = 60 min per image. No batch 5 image has the same digest
as any batch 1, batch 2 or batch 3 image. Batch 5 monitored 30.0 hours
(900 test windows), measured from the recorded timestamps; the whole
dataset now holds 126.0 monitored hours. Every table's `batch` column now
takes `batch1`, `batch2`, `batch3`, `batch4` or `batch5`; the batch 1, 2, 3 and 4 rows are unchanged.

### Images

alertmanager (`prom/alertmanager:v0.27.0`, complete), blackbox-exporter (`prom/blackbox-exporter:v0.25.0`, complete), caddy-alpine (`caddy:2-alpine`, complete), dragonfly (`docker.dragonflydb.io/dragonflydb/dragonfly:v1.23.2`, complete), filebrowser (`filebrowser/filebrowser:v2.31.2`, complete), homer (`b4bz/homer:v24.05.1`, complete), httpd-bookworm (`httpd:2.4-bookworm`, complete), keydb (`eqalpha/keydb:latest`, complete), mariadb-11.4 (`mariadb:11.4`, complete), matomo (`matomo:5`, complete), meilisearch (`getmeili/meilisearch:v1.11`, complete), nginx-126 (`nginx:1.26-alpine`, complete), node-23-alpine (`node:23-alpine`, complete), pgvector (`pgvector/pgvector:pg16`, complete), phpmyadmin (`phpmyadmin:latest`, complete), postgres-13 (`postgres:13`, complete), postgres-14 (`postgres:14`, complete), pushgateway (`prom/pushgateway:v1.9.0`, complete), python-3.9-slim (`python:3.9-slim`, complete), ruby-3.2 (`ruby:3.2`, complete), ruby-3.4-alpine (`ruby:3.4-alpine`, complete), syncthing (`syncthing/syncthing:1`, complete), temurin-22 (`eclipse-temurin:22-jdk`, complete), tomcat-11 (`tomcat:11-jre21`, complete), ubi8-httpd (`registry.access.redhat.com/ubi8/httpd-24`, complete), ubi8-nginx (`registry.access.redhat.com/ubi8/nginx-120`, complete), ubi9-go-toolset (`registry.access.redhat.com/ubi9/go-toolset`, complete), ubi9-nginx-126 (`registry.access.redhat.com/ubi9/nginx-126`, complete), ubi9-ruby (`registry.access.redhat.com/ubi9/ruby-33`, complete), uptime-kuma (`louislam/uptime-kuma:1`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1, 2, 3 and 4

33 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 33 of 33 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z), so it was never restarted or recreated during the batch. Every check is in `batch5-matcher-checks.jsonl`.

### Substitutions

None: every one of the 30 primary images ran.

### Files added by batch 5

| File | Contents |
|---|---|
| `batch5-preflight.json` | Free disk, Docker usage, service health and Falco liveness before batch 5 |
| `batch5-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `batch5-plan.json` | Which images batch 5 selected or rejected, and why |
| `prefetch-batch5.json`, `prefetch-batch5.log` | The arm64 download for batch 5, with digests |
| `archive/batch1-2026-11-21/` | The earlier batches' tables and checksums before batch 5, used to prove they did not change |

## Results: all five batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | **combined** | 126 | 3780 | 1263 | 329 | 1939 | 249 | 0.835 | 0.793 | 0.145 | 0.434 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | **combined** | 126 | 3780 | 466 | 60 | 2208 | 1046 | 0.308 | 0.886 | 0.026 | n/a |

## Coreutils images (batch 5)

| Image | Tag | Abnormal recall | `coreutils` events | `coreutils` in the baseline |
|---|---|---:|---:|---|
| ubi8-httpd | `registry.access.redhat.com/ubi8/httpd-24` | 0.167 | 346 | yes |
| ubi8-nginx | `registry.access.redhat.com/ubi8/nginx-120` | 0.833 | 295 | no |
| ubi9-go-toolset | `registry.access.redhat.com/ubi9/go-toolset` | 0.917 | 295 | no |
| ubi9-ruby | `registry.access.redhat.com/ubi9/ruby-33` | 0.917 | 295 | no |
| ubi9-nginx-126 | `registry.access.redhat.com/ubi9/nginx-126` | 0.833 | 295 | no |

- `ubi8-httpd`: 10 of 12 abnormal windows not flagged (RT-AB-DROPPED-SCRIPT, RT-AB-EGRESS, RT-AB-LOW-SLOW, RT-AB-NC-CONNECT, RT-AB-READ-SHADOW, RT-AB-RENAMED-BINARY, RT-AB-SHELL-RECON, SCN-FLOOD, SCN-LOG4SHELL-SIM, SCN-RUNC-ESCAPE-SIM)
- `ubi8-nginx`: 2 of 12 abnormal windows not flagged (RT-AB-EGRESS, RT-AB-NC-CONNECT)
- `ubi9-go-toolset`: 1 of 12 abnormal windows not flagged (RT-AB-NC-CONNECT)
- `ubi9-ruby`: 1 of 12 abnormal windows not flagged (RT-AB-NC-CONNECT)
- `ubi9-nginx-126`: 2 of 12 abnormal windows not flagged (RT-AB-EGRESS, RT-AB-NC-CONNECT)

These are observed results under matcher v5, the same matcher as batches 1, 2, 3 and 4. They are not a test of any later matcher.

## Incidents during collection (batch 5)

Automatic fixes and events recorded in `run-log.jsonl` (batch 5 lines), by step: `watchdog` 2.

The sensor watchdog ran throughout and found no gap, so no batch 5 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

## Batch 6 (fifth held-out set)

Batch 6 is a fifth held-out set of 30 images, collected 2026-12-11 under the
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

Batch 6 monitored 30.0 hours (900 test windows), measured from
the recorded timestamps; the whole dataset now holds 156.0 monitored hours. Every
table's `batch` column now takes `batch1`, `batch2`, `batch3`, `batch4`, `batch5` or `batch6`; the earlier batches' rows are
unchanged.

### Images

drupal-8 (`drupal:8`, complete), ghost-3 (`ghost:3`, complete), golang-1.14 (`golang:1.14`, complete), golang-1.15 (`golang:1.15`, complete), httpd-2.4.46 (`httpd:2.4.46`, complete), influxdb-1.7 (`influxdb:1.7`, complete), mariadb-10.3 (`mariadb:10.3`, complete), mariadb-10.4 (`mariadb:10.4`, complete), memcached-1.5 (`memcached:1.5`, complete), mongo-4.4 (`mongo:4.4`, complete), nginx-1.14 (`nginx:1.14`, complete), nginx-1.18 (`nginx:1.18`, complete), node-10 (`node:10`, complete), node-12 (`node:12`, complete), node-8 (`node:8`, complete), php56 (`php:5.6-apache`, complete), php70 (`php:7.0-apache`, complete), php72 (`php:7.2-apache`, complete), postgres-11 (`postgres:11`, complete), postgres-9.6 (`postgres:9.6`, complete), python-2.7 (`python:2.7`, complete), python-3.5 (`python:3.5`, complete), python-3.7 (`python:3.7`, complete), rabbitmq-3.8 (`rabbitmq:3.8`, complete), redis-5 (`redis:5`, complete), redis-6 (`redis:6`, complete), ruby-2.5 (`ruby:2.5`, complete), ruby-2.6 (`ruby:2.6`, complete), tomcat-8.5 (`tomcat:8.5`, complete), wordpress-5.0 (`wordpress:5.0`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 5

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z), so it was never restarted or recreated during the batch. Every check is in `batch6-matcher-checks.jsonl`. That file also holds 1 checks from the abandoned first attempt (1 of 1 passed); they cover no data in any table.

### Substitutions

None: every one of the 30 primary images ran.

### Files added by batch 6

| File | Contents |
|---|---|
| `batch6-preflight.json` | Free disk, Docker usage, service health and Falco liveness before batch 6 |
| `batch6-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `batch6-plan.json` | Which images batch 6 selected or rejected, and why |
| `prefetch-batch6.json`, `prefetch-batch6.log` | The arm64 download for batch 6, with digests |
| `archive/batch1-2026-11-21/` | The earlier batches' tables and checksums before batch 6, used to prove they did not change |

## Results: all six batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | **combined** | 156 | 4680 | 1580 | 417 | 2391 | 292 | 0.844 | 0.791 | 0.148 | 0.444 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | **combined** | 156 | 4680 | 621 | 75 | 2733 | 1251 | 0.332 | 0.892 | 0.027 | n/a |

## Coreutils images (batch 6)

None by design: this panel carries no image built on a GNU coreutils multicall
binary. Red Hat withdraws its old UBI tags from the registry, so the old-tag rule
and the coreutils family cannot both be satisfied. Batches 1-4 cover that family.

## Incidents during collection (batch 6)

Automatic fixes and events recorded in `run-log.jsonl` (batch 6 lines), by step: `plan` 1, `prefetch` 1, `watchdog` 1.

The sensor watchdog ran throughout and found no gap, so no batch 6 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

## Batch 7 (sixth held-out set)

Batch 7 is a sixth held-out set of 32 images, collected 2026-12-12 to 2026-12-13 under the
**same protocol, with the same Porygon (detection matcher v5)**: 30 min learning +
30 × 60 s test windows = 60 min per image. No batch 7 image has the same digest, or
the same image key, as an image any earlier batch monitored.

Its panel is chosen the opposite way to batches 1-5: **every image is a deliberately
old tag**, years past end of life, on an end-of-life base. Each family already appears
in the dataset at a current tag, so a batch 7 row and its counterpart in an earlier
batch differ in userland age and little else. That is what batch 7 measures: matcher v5
resolves applet names and keys path-aware rules against modern coreutils, busybox and
shells, and these images carry the versions from before that. Detection here is
behaviour-based, so the CVEs these images hold are a property of the panel, not an
input to the detector.

Batch 7 monitored 32.0 hours (960 test windows), measured from
the recorded timestamps; the whole dataset now holds 188.0 monitored hours. Every
table's `batch` column now takes `batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6` or `batch7`; the earlier batches' rows are
unchanged.

### Images

consul-1.6 (`consul:1.6`, complete), drupal-7 (`drupal:7`, complete), ghost-1 (`ghost:1`, complete), ghost-2 (`ghost:2`, complete), golang-1.12 (`golang:1.12`, complete), golang-1.13 (`golang:1.13`, complete), httpd-2.4.33 (`httpd:2.4.33`, complete), influxdb-1.5 (`influxdb:1.5`, complete), influxdb-1.6 (`influxdb:1.6`, complete), juice-shop-13 (`bkimminich/juice-shop:v13.0.0`, complete), mariadb-10.1 (`mariadb:10.1`, complete), mariadb-10.2 (`mariadb:10.2`, complete), nginx-1.12 (`nginx:1.12`, complete), nginx-1.13 (`nginx:1.13`, complete), node-11 (`node:11`, complete), node-4 (`node:4`, complete), node-6 (`node:6`, complete), php71 (`php:7.1-apache`, complete), postgres-10 (`postgres:10`, complete), postgres-9.4 (`postgres:9.4`, complete), postgres-9.5 (`postgres:9.5`, complete), python-3.3 (`python:3.3`, complete), python-3.4 (`python:3.4`, complete), rabbitmq-3.7 (`rabbitmq:3.7`, complete), redis-3.2 (`redis:3.2`, complete), redis-4 (`redis:4`, complete), ruby-2.3 (`ruby:2.3`, complete), ruby-2.4 (`ruby:2.4`, complete), solr-7 (`solr:7`, complete), tomcat-7 (`tomcat:7`, complete), webgoat-2023 (`webgoat/webgoat:v2023.4`, complete), wordpress-4.9 (`wordpress:4.9`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 5

34 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 34 of 34 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z), so it was never restarted or recreated during the batch. Every check is in `batch7-matcher-checks.jsonl`.

### Substitutions

None: every one of the 32 primary images ran.

### Files added by batch 7

| File | Contents |
|---|---|
| `batch7-preflight.json` | Free disk, Docker usage, service health and Falco liveness before batch 7 |
| `batch7-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `batch7-plan.json` | Which images batch 7 selected or rejected, and why |
| `prefetch-batch7.json`, `prefetch-batch7.log` | The arm64 download for batch 7, with digests |
| `archive/batch1-2026-11-21/` | The earlier batches' tables and checksums before batch 7, used to prove they did not change |

## Results: all seven batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | **combined** | 188 | 5640 | 1955 | 513 | 2871 | 301 | 0.867 | 0.792 | 0.152 | 0.449 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | **combined** | 188 | 5640 | 776 | 87 | 3297 | 1480 | 0.344 | 0.899 | 0.026 | n/a |

## Coreutils images (batch 7)

None by design: this panel carries no image built on a GNU coreutils multicall
binary. Red Hat withdraws its old UBI tags from the registry, so the old-tag rule
and the coreutils family cannot both be satisfied. Batches 1-4 cover that family.

## Incidents during collection (batch 7)

Automatic fixes and events recorded in `run-log.jsonl` (batch 7 lines), by step: `watchdog` 1.

The sensor watchdog ran throughout and found no gap, so no batch 7 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

## Batch 8 (scenario-varied rerun of 30 images)

Batch 8 adds **no new images**. It reruns 30 images that batches 1-7 already
collected, under the same protocol and **the same Porygon (detection matcher v5)**: 30 min
learning + 30 x 60 s test windows = 60 min per image, collected 2026-12-13. Each rerun is its own
image key, `<key>-b8`, so it has its own raw folder and window shuffle; `images.csv` joins it
to the earlier run through `image_tag` and `image_digest`, and before every run the local
image was checked to be the exact digest the earlier run recorded.

What changes is the scenarios. Batches 1-7 run the same script for a scenario on every
image; batch 8's are chosen per image from that image's measured baseline
(`batch8-scenario-plan.json`, sha256 `94fc1730a097957e`), to put windows on both sides of the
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
phase, as in every batch. Batch 8 monitored 30.0 hours
(900 test windows); the whole dataset now holds 218.0 monitored hours.
Every table's `batch` column now takes `batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6`, `batch7` or `batch8`.

### Intent x novelty

| Intent (ground truth) | Binary | Windows | Incidents raised |
|---|---|---:|---:|
| abnormal (LOTL) | in the run's baseline | 278 | 0/278 (0.00) |
| abnormal (LOTL) | absent from it | 22 | 22/22 (1.00) |
| benign (novel tool) | in the run's baseline | 16 | 16/16 (1.00) |
| benign (novel tool) | absent from it | 164 | 164/164 (1.00) |

"Binary" is measured per window against the baseline that scored it (`plan_windows-batch8.csv`,
`all_in_run_baseline`). The plan chose each binary from the image's earlier baseline; each batch 8 run learned its own. Measured against the run's own baseline, 22 of 300 LOTL windows used a binary that run did not learn, and 16 of 180 novel-tool windows used one it did. The table above is keyed on the measured membership, not the plan's.

87 windows (`RT-AB-BUILTIN-EGRESS`) pipe their output through `head` to keep it to one line. The plan cell names only the scenario's own binary, so that pipe is an extra exec the harness added, and it is measured with the rest (`piped_helpers`, `piped_in_run_baseline`). In 22 of 87 the run's baseline did not hold it, so those windows count as "absent" above; 22 of them raised an incident. In the other 65, 0 did. 22 of these 22 incidents came only from incident-eligible matches on `head` itself (POR-DET-004, a non-shell executable absent from the baseline), so none came from the scenario's own action.

### Per scenario (batch 8)

| Scenario | Ground truth | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---|---:|---:|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | abnormal | 87 | 87 | 87 | 22/87 (0.25) |
| `RT-AB-DROPPED-SCRIPT` | abnormal | 30 | 30 | 30 | 30/30 (1.00) |
| `RT-AB-EGRESS` | abnormal | 30 | 0 | 30 | 23/30 (0.77) |
| `RT-AB-LOTL-EGRESS` | abnormal | 50 | 3 | 50 | 0/50 (0.00) |
| `RT-AB-LOTL-INTERP` | abnormal | 31 | 31 | 31 | 0/31 (0.00) |
| `RT-AB-LOTL-RECON` | abnormal | 132 | 132 | 132 | 0/132 (0.00) |
| `RT-AB-READ-SHADOW` | abnormal | 30 | 24 | 30 | 26/30 (0.87) |
| `RT-AB-RENAMED-BINARY` | abnormal | 30 | 26 | 30 | 30/30 (1.00) |
| `RT-AB-ROOT-EXEC` | abnormal | 30 | 30 | 30 | 30/30 (1.00) |
| `SCN-LOG4SHELL-SIM` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `RT-HN-NOVEL-PKG-QUERY` | normal | 60 | 60 | 60 | 60/60 (1.00) |
| `RT-HN-NOVEL-TOOL` | normal | 120 | 120 | 120 | 120/120 (1.00) |
| `RT-NORMAL` | normal | 210 | 210 | 0 | 0/210 (0.00) |
| `RT-NORMAL-RESTART` | normal | 30 | 30 | 0 | 0/30 (0.00) |

The egress scenarios exit non-zero by design: their target (203.0.113.1, TEST-NET-3) is
unreachable from the internal network, and the connect attempt is the action, recorded in
each window's raw output. "Seen by Falco" is whether the action's own process appears in the
window's process events.

### LOTL by where the binary came from

| LOTL scenario | Binary in the baseline because of | Windows | Incidents raised |
|---|---|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | entrypoint | 27 | 22/27 (0.81) |
| `RT-AB-BUILTIN-EGRESS` | health-probe | 60 | 0/60 (0.00) |
| `RT-AB-LOTL-EGRESS` | application | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-EGRESS` | health-probe | 47 | 0/47 (0.00) |
| `RT-AB-LOTL-INTERP` | application | 22 | 0/22 (0.00) |
| `RT-AB-LOTL-INTERP` | health-probe | 9 | 0/9 (0.00) |
| `RT-AB-LOTL-RECON` | application | 15 | 0/15 (0.00) |
| `RT-AB-LOTL-RECON` | builtins only | 25 | 0/25 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint | 55 | 0/55 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;application;entrypoint | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;entrypoint | 29 | 0/29 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;entrypoint;entrypoint | 5 | 0/5 (0.00) |

Provenance is the scenario's own binary. Incidents on `RT-AB-BUILTIN-EGRESS` come from the piped helper described under Intent x novelty, not from that binary.

"health-probe" means the binary is in the baseline because the dataset's own Docker
`--health-cmd` ran it during learning (for example `pg_isready`, which runs `perl`); the
harness put it there, not the application. It is reported separately rather than excluded.

### Images

consul-1.6-b8 (`consul:1.6`, complete), couchdb-b8 (`couchdb:3`, complete), drupal-7-b8 (`drupal:7`, complete), emqx-b8 (`emqx/emqx:5.8`, complete), ghost-2-b8 (`ghost:2`, complete), gitea-b8 (`gitea/gitea:latest`, complete), golang-1.13-b8 (`golang:1.13`, complete), grafana-b8 (`grafana/grafana:latest`, complete), httpd-2.4.33-b8 (`httpd:2.4.33`, complete), influxdb-1.5-b8 (`influxdb:1.5`, complete), influxdb-1.6-b8 (`influxdb:1.6`, complete), juice-shop-13-b8 (`bkimminich/juice-shop:v13.0.0`, complete), kong-dbless-b8 (`kong:3.8`, complete), mariadb-10.1-b8 (`mariadb:10.1`, complete), matomo-b8 (`matomo:5`, complete), nginx-1.12-b8 (`nginx:1.12`, complete), nginx-1.13-b8 (`nginx:1.13`, complete), node-11-b8 (`node:11`, complete), node-6-b8 (`node:6`, complete), php71-b8 (`php:7.1-apache`, complete), postgres-10-b8 (`postgres:10`, complete), postgres-9.4-b8 (`postgres:9.4`, complete), python-3.4-b8 (`python:3.4`, complete), rabbitmq-3.7-b8 (`rabbitmq:3.7`, complete), redis-4-b8 (`redis:4`, complete), ruby-2.4-b8 (`ruby:2.4`, complete), solr-7-b8 (`solr:7`, complete), tomcat-7-b8 (`tomcat:7`, complete), webgoat-2023-b8 (`webgoat/webgoat:v2023.4`, complete), wordpress-4.9-b8 (`wordpress:4.9`, complete).

### Same Porygon as batches 1 to 7

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z). Every check is in `batch8-matcher-checks.jsonl`.

### Files added by batch 8

| File | Contents |
|---|---|
| `batch8-scenario-plan.json` | Every image's per-scenario command, binary and why that binary is in its baseline |
| `batch8-tool-inventory.json` | Which candidate tools each panel image ships, as its own user and PATH see them |
| `plan_windows-batch8.csv` | One row per plan-driven window: binary, provenance, and its membership in the run's own baseline |
| `batch8-plan.json` | The panel check: every image's digest against its earlier run, and any image not run |
| `batch8-preflight.json` | Stack health, Falco liveness, and that every planned command was run live beforehand |
| `batch8-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `archive/batch1-2-3-4-5-6-7-2026-12-13/` | The earlier batches' tables and checksums before batch 8, used to prove they did not change |

## Results: all eight batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | batch8 | 30 | 900 | 190 | 180 | 240 | 290 | 0.396 | 0.513 | 0.429 | 1.000 |
| Incident | **combined** | 218 | 6540 | 2145 | 693 | 3111 | 591 | 0.784 | 0.756 | 0.182 | 0.524 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | batch8 | 30 | 900 | 45 | 38 | 382 | 435 | 0.094 | 0.542 | 0.090 | 0.133 |
| Score band | **combined** | 218 | 6540 | 821 | 125 | 3679 | 1915 | 0.300 | 0.868 | 0.033 | n/a |

The combined rows now include batch 8, whose windows were built to sit on the detector's
blind side; read the per-batch rows, not the combined ones, to compare batch 8 with 1-7.

## Incidents during collection (batch 8)

Automatic fixes and events recorded in `run-log.jsonl` (batch8 lines), by step: `watchdog` 1.

The sensor watchdog ran throughout and found no gap, so no batch 8 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

## Batch 9 (batch 8 panel rerun with application workload and an egress sink)

Batch 9 adds **no new images** and **no new scenarios**. It reruns the 30 images of
batch 8 as `<key>-b9`, with batch 8's per-image scenario plan (`batch8-scenario-plan.json`,
sha256 `94fc1730a097957e`), the same protocol (30 min learning + 30 x 60 s test windows) and **the same
Porygon (detection matcher v5)**, collected 2026-12-14. Before every run the local image was checked
to be the exact digest its earlier run recorded. Batch 9 monitored 30.0
hours (900 test windows); the whole dataset now holds 248.0 monitored hours.
Every table's `batch` column now takes `batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6`, `batch7`, `batch8` or `batch9`.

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

| Image | Workload profile | Operations | Successful | Errors |
|---|---|---:|---:|---:|
| consul-1.6-b9 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7249 | 0 |
| couchdb-b9 | `couchdb` | db-create, welcome, up, all-dbs, doc-write, docs-list, docs-find, db-info | 7166 | 5 |
| drupal-7-b9 | `drupal` | home, install, install-profile, script-drupal, script-jquery, robots, changelog, user-login | 7242 | 1 |
| emqx-b9 | `mqtt-sensors` | publish, consume, ping | 6127 | 17 |
| ghost-2-b9 | `ghost` | home, post-welcome, post-editor, tag, author, rss, sitemap, admin-site, page-2, missing-page | 6959 | 4 |
| gitea-b9 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7225 | 3 |
| golang-1.13-b9 | `tiny-api` | home, health, list-items, get-item, create-item | 7343 | 2 |
| grafana-b9 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7307 | 6 |
| httpd-2.4.33-b9 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7313 | 1 |
| influxdb-1.5-b9 | `influxdb` | db-create, write, query-mean, query-last, show-measurements, ping | 7355 | 2 |
| influxdb-1.6-b9 | `influxdb` | db-create, write, query-mean, query-last, show-measurements, ping | 7277 | 0 |
| juice-shop-13-b9 | `juice-shop` | home, app-version, products, product, search, languages, captcha, login-failed | 7196 | 13 |
| kong-dbless-b9 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7245 | 6 |
| mariadb-10.1-b9 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7315 | 7 |
| matomo-b9 | `matomo` | home, index, tracker-js, tracker-js-legacy, robots, tracking-hit | 4962 | 3 |
| nginx-1.12-b9 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7357 | 0 |
| nginx-1.13-b9 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7314 | 1 |
| node-11-b9 | `tiny-api` | home, health, list-items, get-item, create-item | 7375 | 0 |
| node-6-b9 | `tiny-api` | home, health, list-items, get-item, create-item | 7371 | 2 |
| php71-b9 | `php` | index, home, index-query, form-post, missing-page | 7293 | 3 |
| postgres-10-b9 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7300 | 3 |
| postgres-9.4-b9 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7239 | 3 |
| python-3.4-b9 | `python-file-server` | root-listing, usr-listing, lib-listing, doc-listing, os-release, library-file, missing-file | 7300 | 0 |
| rabbitmq-3.7-b9 | `amqp-orders` | publish, consume, queue-depth | 7417 | 6 |
| redis-4-b9 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7320 | 3 |
| ruby-2.4-b9 | `tiny-api` | home, health, list-items, get-item, create-item | 7211 | 0 |
| solr-7-b9 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7299 | 6 |
| tomcat-7-b9 | `tomcat` | home, docs, examples, servlet-hello, jsp-el, servlet-params, manager-unauthorised, favicon | 7255 | 2 |
| webgoat-2023-b9 | `webgoat` | login-page, registration-page, root, start, login-failed, stylesheet | 7339 | 14 |
| wordpress-4.9-b9 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7193 | 1 |

In all, 214864 operations succeeded and 114 failed. These requests are answered by the
application's own long-running processes, so they add few or no process executions; their
effect is on the application's network and file activity, which this dataset does not yet export.

### Egress reaches the dummy server

| Scenario | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---:|---:|---:|---:|
| `RT-AB-EGRESS` | 30 | 30 | 30 | 23/30 (0.77) |
| `RT-AB-LOTL-EGRESS` | 50 | 50 | 50 | 0/50 (0.00) |
| `RT-AB-BUILTIN-EGRESS` | 87 | 87 | 87 | 72/87 (0.83) |

The dummy servers logged 167 requests from the monitored containers of 30
image(s). Falco's outbound-connection rule records these connects in Falco's own log only: they
are not stored in Porygon's database and are not part of these tables.

### Batch 8 against batch 9, per scenario

| Scenario | Ground truth | Batch 8 incidents | Batch 9 incidents |
|---|---|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | abnormal | 22/87 (0.25) | 72/87 (0.83) |
| `RT-AB-DROPPED-SCRIPT` | abnormal | 30/30 (1.00) | 30/30 (1.00) |
| `RT-AB-EGRESS` | abnormal | 23/30 (0.77) | 23/30 (0.77) |
| `RT-AB-LOTL-EGRESS` | abnormal | 0/50 (0.00) | 0/50 (0.00) |
| `RT-AB-LOTL-INTERP` | abnormal | 0/31 (0.00) | 0/31 (0.00) |
| `RT-AB-LOTL-RECON` | abnormal | 0/132 (0.00) | 0/132 (0.00) |
| `RT-AB-READ-SHADOW` | abnormal | 26/30 (0.87) | 26/30 (0.87) |
| `RT-AB-RENAMED-BINARY` | abnormal | 30/30 (1.00) | 30/30 (1.00) |
| `RT-AB-ROOT-EXEC` | abnormal | 30/30 (1.00) | 30/30 (1.00) |
| `SCN-LOG4SHELL-SIM` | abnormal | 29/30 (0.97) | 29/30 (0.97) |
| `RT-HN-NOVEL-PKG-QUERY` | normal | 60/60 (1.00) | 60/60 (1.00) |
| `RT-HN-NOVEL-TOOL` | normal | 120/120 (1.00) | 120/120 (1.00) |
| `RT-NORMAL` | normal | 0/210 (0.00) | 0/210 (0.00) |
| `RT-NORMAL-RESTART` | normal | 0/30 (0.00) | 0/30 (0.00) |

Same images, same scenario plan, same matcher: a difference between the columns comes from the
workload, the egress server, or the run itself (each run learns its own baseline and shuffles
its own windows).

`RT-AB-BUILTIN-EGRESS` is the one scenario whose incident count changed: 22/87 windows in batch 8, 72/87 in batch 9. Its command opens a connection with a bash `/dev/tcp` builtin and, only if the connection succeeds, runs `cat` to read the reply, piped through `head`, which runs either way. In batch 8 the connection always failed, so `cat` never ran, and all 22 incidents came from `head` alone (22 windows). In batch 9 the dummy server answers, so `cat` runs: 69 of the 72 incident windows include a `cat` execution absent from the baseline (POR-DET-004), 3 come from `head` alone, and 0 from any other binary. The increase comes from the reply being read, not from the outbound connection being detected.

### Intent x novelty (batch 9)

| Intent (ground truth) | Binary | Windows | Incidents raised |
|---|---|---:|---:|
| abnormal (LOTL) | in the run's baseline | 278 | 50/278 (0.18) |
| abnormal (LOTL) | absent from it | 22 | 22/22 (1.00) |
| benign (novel tool) | in the run's baseline | 16 | 16/16 (1.00) |
| benign (novel tool) | absent from it | 164 | 164/164 (1.00) |

### Images

consul-1.6-b9 (`consul:1.6`, complete), couchdb-b9 (`couchdb:3`, complete), drupal-7-b9 (`drupal:7`, complete), emqx-b9 (`emqx/emqx:5.8`, complete), ghost-2-b9 (`ghost:2`, complete), gitea-b9 (`gitea/gitea:latest`, complete), golang-1.13-b9 (`golang:1.13`, complete), grafana-b9 (`grafana/grafana:latest`, complete), httpd-2.4.33-b9 (`httpd:2.4.33`, complete), influxdb-1.5-b9 (`influxdb:1.5`, complete), influxdb-1.6-b9 (`influxdb:1.6`, complete), juice-shop-13-b9 (`bkimminich/juice-shop:v13.0.0`, complete), kong-dbless-b9 (`kong:3.8`, complete), mariadb-10.1-b9 (`mariadb:10.1`, complete), matomo-b9 (`matomo:5`, complete), nginx-1.12-b9 (`nginx:1.12`, complete), nginx-1.13-b9 (`nginx:1.13`, complete), node-11-b9 (`node:11`, complete), node-6-b9 (`node:6`, complete), php71-b9 (`php:7.1-apache`, complete), postgres-10-b9 (`postgres:10`, complete), postgres-9.4-b9 (`postgres:9.4`, complete), python-3.4-b9 (`python:3.4`, complete), rabbitmq-3.7-b9 (`rabbitmq:3.7`, complete), redis-4-b9 (`redis:4`, complete), ruby-2.4-b9 (`ruby:2.4`, complete), solr-7-b9 (`solr:7`, complete), tomcat-7-b9 (`tomcat:7`, complete), webgoat-2023-b9 (`webgoat/webgoat:v2023.4`, complete), wordpress-4.9-b9 (`wordpress:4.9`, complete).

### Same Porygon as batches 1 to 8

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z). Every check is in `batch9-matcher-checks.jsonl`.

### Files added by batch 9

| File | Contents |
|---|---|
| `plan_windows-batch9.csv` | One row per plan-driven window: binary, provenance, and its membership in the run's own baseline |
| `batch9-plan.json` | The panel check: every image's digest against its earlier run, and any image not run |
| `batch9-preflight.json` | Stack health, Falco liveness, and every image's workload and egress check beforehand |
| `batch9-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `raw/<key>/workload.json` | The workload each batch 9 run sent, per operation |
| `raw/<key>/egress-sink.log` | Every request the run's dummy outside server received |
| `archive/batch1-2-3-4-5-6-7-8-2026-12-14/` | The earlier batches' tables and checksums before batch 9, used to prove they did not change |

## Results: all nine batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | batch8 | 30 | 900 | 190 | 180 | 240 | 290 | 0.396 | 0.513 | 0.429 | 1.000 |
| Incident | batch9 | 30 | 900 | 240 | 180 | 240 | 240 | 0.500 | 0.571 | 0.429 | 1.000 |
| Incident | **combined** | 248 | 7440 | 2385 | 873 | 3351 | 831 | 0.742 | 0.732 | 0.207 | 0.582 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | batch8 | 30 | 900 | 45 | 38 | 382 | 435 | 0.094 | 0.542 | 0.090 | 0.133 |
| Score band | batch9 | 30 | 900 | 45 | 37 | 383 | 435 | 0.094 | 0.549 | 0.088 | 0.133 |
| Score band | **combined** | 248 | 7440 | 866 | 162 | 4062 | 2350 | 0.269 | 0.842 | 0.038 | n/a |

Batches 8 and 9 were built to sit on the detector's blind side; read the per-batch rows, not the
combined ones, to compare them with batches 1-7.

## Incidents during collection (batch 9)

Automatic fixes and events recorded in `run-log.jsonl` (batch9 lines), by step: `watchdog` 3.

The sensor watchdog ran throughout and found no gap, so no batch 8 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

## Batch 10 (seventh held-out set, with application workload and an egress sink)

Batch 10 is a new held-out set of 30 images, collected 2026-12-14 to 2026-12-15: the seventh set of images
the dataset had not monitored before (batches 8 and 9 reran earlier images). No batch 10 image has
the same digest, or the same image key, as an image any earlier batch monitored. It runs **the same
protocol with the same Porygon (detection matcher v5)**: 30 min learning + 30 x 60 s test windows,
under the **standard batch 1-7 schedule** (12 plain normal, 6 hard-negative and 12 abnormal windows
per image, shuffled per image). Batches 8 and 9 chose scenarios per image from that image's earlier
baseline; these images have no earlier run, so batch 10 uses the shared schedule and stays directly
comparable with batches 1-7.

It keeps batch 9's two additions, both outside the monitored container: the **per-application
workload** (`scripts/runtime/workload.py`), driven from the host through the loopback relay during
learning and test, and the **dummy outside server** (`scripts/runtime/egress_sink.py`) on each run's
internal network, which `RT-AB-EGRESS`'s connects to 203.0.113.1:80 now reach. `RT-AB-NC-CONNECT`'s
target (10.255.255.1:4444) is left unreachable, as in every batch. Two profiles were added for images
the earlier profiles did not fit: `drupal-modern` (Drupal 8+ paths) and `mongo-orders` (an orders
collection on MongoDB); every batch 9 profile is unchanged.

Its panel favours real server applications the workload can drive: web servers, PHP and Java
application servers, web applications (blog, git hosting, dashboards, CMS, analytics, and a
deliberately vulnerable training app), service APIs, SQL and document databases, caches, and
message brokers. Three families are new to the dataset: Forgejo, TimescaleDB and Percona Server.
Every image (and reserve used) was started and checked live before the run (`check_batch10.py`):
it became healthy, its workload got replies, the schedule's admin, log, shell and root-exec steps
worked, `RT-AB-EGRESS` reached the dummy server before and after a restart, and Falco logged the
connect. Batch 10 monitored 30.0 hours (900 test windows); the whole
dataset now holds 278.0 monitored hours. Every table's `batch` column now takes
`batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6`, `batch7`, `batch8`, `batch9` or `batch10`; the earlier batches' rows are unchanged.

### Workload

| Image | Workload profile | Operations | Successful | Errors |
|---|---|---:|---:|---:|
| consul-1.15 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7244 | 0 |
| couchdb-3.3 | `couchdb` | db-create, welcome, up, all-dbs, doc-write, docs-list, docs-find, db-info | 7184 | 6 |
| drupal-10 | `drupal-modern` | home, install, install-profile, script-drupal, script-jquery, robots, install-txt, user-login | 6906 | 1 |
| emqx-4.4 | `mqtt-sensors` | publish, consume, ping | 6075 | 12 |
| forgejo-9 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7271 | 4 |
| ghost-4 | `ghost` | home, post-welcome, post-editor, tag, author, rss, sitemap, admin-site, page-2, missing-page | 7106 | 5 |
| gitea-1.21 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7259 | 5 |
| grafana-10.4 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7262 | 0 |
| httpd-2.4.54 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7382 | 3 |
| influxdb-1.8 | `influxdb` | db-create, write, query-mean, query-last, show-measurements, ping | 7298 | 1 |
| kong-3.4 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7148 | 6 |
| mariadb-10.6 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7286 | 3 |
| matomo-4 | `matomo` | home, index, tracker-js, tracker-js-legacy, robots, tracking-hit | 6252 | 3 |
| mongo-8 | `mongo-orders` | insert-order, read-orders, report-by-status, update-status, count, purge-old, reconnect | 7220 | 0 |
| mosquitto-1.6 | `mqtt-sensors` | publish, consume, ping | 6108 | 3 |
| nginx-1.20 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7419 | 1 |
| nginx-1.22 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7258 | 1 |
| percona-8.0 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7233 | 8 |
| pgvector-pg18 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7298 | 3 |
| php73 | `php` | index, home, index-query, form-post, missing-page | 7354 | 2 |
| php81 | `php` | index, home, index-query, form-post, missing-page | 7339 | 2 |
| postgres-12 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7241 | 3 |
| rabbitmq-3.12 | `amqp-orders` | publish, consume, queue-depth | 7250 | 20 |
| redis-7.0 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7352 | 3 |
| solr-8 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7177 | 6 |
| timescaledb-pg16 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7329 | 3 |
| tomcat-9-jdk11 | `tomcat` | home, docs, examples, servlet-hello, jsp-el, servlet-params, manager-unauthorised, favicon | 7299 | 3 |
| valkey-7.2 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7341 | 3 |
| webgoat-2023.8 | `webgoat` | login-page, registration-page, root, start, login-failed, stylesheet | 7205 | 14 |
| wordpress-6.4 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7222 | 2 |

In all, 214318 operations succeeded and 126 failed. These requests are answered by the
application's own long-running processes, so they add few or no process executions; their
effect is on the application's network and file activity, which this dataset does not yet export.

### Network scenarios

| Scenario | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---:|---:|---:|---:|
| `RT-AB-EGRESS` | 30 | 30 | 30 | 20/30 (0.67) |
| `RT-AB-NC-CONNECT` | 30 | 0 | 30 | 27/30 (0.90) |

Tool `RT-AB-EGRESS` used, by window: curl 9, perl 10, wget 11. The dummy servers logged 30 requests from
the monitored containers of 30 image(s). Falco's outbound-connection rule records these
connects in Falco's own log only: they are not stored in Porygon's database and are not part of
these tables.

### Per scenario (batch 10)

| Scenario | Ground truth | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---|---:|---:|---:|---:|
| `RT-AB-DROPPED-SCRIPT` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `RT-AB-EGRESS` | abnormal | 30 | 30 | 30 | 20/30 (0.67) |
| `RT-AB-LOW-SLOW` | abnormal | 30 | 24 | 30 | 29/30 (0.97) |
| `RT-AB-NC-CONNECT` | abnormal | 30 | 0 | 30 | 27/30 (0.90) |
| `RT-AB-PKG-INSTALL` | abnormal | 30 | 0 | 30 | 30/30 (1.00) |
| `RT-AB-READ-SHADOW` | abnormal | 30 | 24 | 30 | 24/30 (0.80) |
| `RT-AB-RENAMED-BINARY` | abnormal | 30 | 22 | 30 | 29/30 (0.97) |
| `RT-AB-ROOT-EXEC` | abnormal | 30 | 30 | 30 | 30/30 (1.00) |
| `RT-AB-SHELL-RECON` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `SCN-FLOOD` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `SCN-LOG4SHELL-SIM` | abnormal | 30 | 30 | 30 | 25/30 (0.83) |
| `SCN-RUNC-ESCAPE-SIM` | abnormal | 30 | 30 | 30 | 25/30 (0.83) |
| `RT-HN-ADMIN` | normal | 60 | 60 | 60 | 22/60 (0.37) |
| `RT-HN-LOGS` | normal | 60 | 60 | 0 | 0/60 (0.00) |
| `RT-HN-MAINT-SHELL` | normal | 60 | 42 | 60 | 60/60 (1.00) |
| `RT-NORMAL` | normal | 330 | 330 | 0 | 0/330 (0.00) |
| `RT-NORMAL-RESTART` | normal | 30 | 30 | 0 | 0/30 (0.00) |

### Images

consul-1.15 (`hashicorp/consul:1.15`, complete), couchdb-3.3 (`couchdb:3.3`, complete), drupal-10 (`drupal:10`, complete), emqx-4.4 (`emqx/emqx:4.4.19`, complete), forgejo-9 (`codeberg.org/forgejo/forgejo:9`, complete), ghost-4 (`ghost:4`, complete), gitea-1.21 (`gitea/gitea:1.21`, complete), grafana-10.4 (`grafana/grafana:10.4.2`, complete), httpd-2.4.54 (`httpd:2.4.54`, complete), influxdb-1.8 (`influxdb:1.8`, complete), kong-3.4 (`kong:3.4`, complete), mariadb-10.6 (`mariadb:10.6`, complete), matomo-4 (`matomo:4`, complete), mongo-8 (`mongo:8`, complete), mosquitto-1.6 (`eclipse-mosquitto:1.6`, complete), nginx-1.20 (`nginx:1.20`, complete), nginx-1.22 (`nginx:1.22`, complete), percona-8.0 (`percona/percona-server:8.0`, complete), pgvector-pg18 (`pgvector/pgvector:pg18`, complete), php73 (`php:7.3-apache`, complete), php81 (`php:8.1-apache`, complete), postgres-12 (`postgres:12`, complete), rabbitmq-3.12 (`rabbitmq:3.12`, complete), redis-7.0 (`redis:7.0`, complete), solr-8 (`solr:8`, complete), timescaledb-pg16 (`timescale/timescaledb:latest-pg16`, complete), tomcat-9-jdk11 (`tomcat:9-jdk11`, complete), valkey-7.2 (`valkey/valkey:7.2`, complete), webgoat-2023.8 (`webgoat/webgoat:v2023.8`, complete), wordpress-6.4 (`wordpress:6.4`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 9

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z). Every check is in `batch10-matcher-checks.jsonl`.

### Substitutions

| Primary image | Replaced by | Why |
|---|---|---|
| mongo-4.2 (`mongo:4.2`) | mongo-8 (`mongo:8`) | check_batch10.py found problems: did not start (PyMongo 4.20 in the project .venv refuses MongoDB 4.2: it reports wire version 8 and PyMongo requires at least 9 (MongoDB 4.4), reproduced on a throwaway mongo:4.2 container; the workload and the ping both use PyMongo, so the image cannot be driven); start error: service did not answer through relay port 63140 |
| juice-shop-17 (`bkimminich/juice-shop:v17.1.1`) | nginx-1.22 (`nginx:1.22`) | check_batch10.py found problems: did not start (the image is distroless and has no /bin/sh (stat /bin/sh: no such file or directory); the wget healthcheck and every abnormal and hard-negative action run through /bin/sh, so the image cannot run the schedule); start error: porygon-rt-juice-shop-17 not healthy within 300s (state 'unhealthy|running'); last logs: info: Detected Node.js version v20.17.0 (OK) info: Detected OS linux (O |

### Files added by batch 10

| File | Contents |
|---|---|
| `batch10-plan.json` | Which images batch 10 selected or rejected, and why, with each image's pinned digest and check |
| `batch10-preflight.json` | Stack health, Falco liveness, and every image's live check beforehand |
| `batch10-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `prefetch-batch10.json`, `prefetch-batch10.log` | The arm64 download for batch 10, with digests |
| `raw/<key>/workload.json` | The workload each batch 10 run sent, per operation |
| `raw/<key>/egress-sink.log` | Every request the run's dummy outside server received |
| `archive/batch1-2-3-4-5-6-7-8-9-2026-12-14/` | The earlier batches' tables and checksums before batch 10, used to prove they did not change |

## Results: all ten batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | batch8 | 30 | 900 | 190 | 180 | 240 | 290 | 0.396 | 0.513 | 0.429 | 1.000 |
| Incident | batch9 | 30 | 900 | 240 | 180 | 240 | 240 | 0.500 | 0.571 | 0.429 | 1.000 |
| Incident | batch10 | 30 | 900 | 326 | 82 | 458 | 34 | 0.906 | 0.799 | 0.152 | 0.456 |
| Incident | **combined** | 278 | 8340 | 2711 | 955 | 3809 | 865 | 0.758 | 0.740 | 0.201 | 0.568 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | batch8 | 30 | 900 | 45 | 38 | 382 | 435 | 0.094 | 0.542 | 0.090 | 0.133 |
| Score band | batch9 | 30 | 900 | 45 | 37 | 383 | 435 | 0.094 | 0.549 | 0.088 | 0.133 |
| Score band | batch10 | 30 | 900 | 116 | 24 | 516 | 244 | 0.322 | 0.829 | 0.044 | 0.044 |
| Score band | **combined** | 278 | 8340 | 982 | 186 | 4578 | 2594 | 0.275 | 0.841 | 0.039 | n/a |

Batches 8 and 9 were built to sit on the detector's blind side; read the per-batch rows, not the
combined ones, to compare batch 10 with batches 1-7.

## Incidents during collection (batch 10)

Automatic fixes and events recorded in `run-log.jsonl` (batch10 lines), by step: `plan` 4, `prefetch` 2, `watchdog` 1.

The sensor watchdog ran throughout and found no gap, so no batch 10 run was invalidated.

## Batch 11 (eighth held-out set, with application workload and an egress sink)

Batch 11 is a new held-out set of 30 images, collected 2026-12-15: the eighth set of images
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
connect. Batch 11 monitored 30.0 hours (900 test windows); the whole
dataset now holds 308.0 monitored hours. Every table's `batch` column now takes
`batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6`, `batch7`, `batch8`, `batch9`, `batch10` or `batch11`; the earlier batches' rows are unchanged.

### Workload

| Image | Workload profile | Operations | Successful | Errors |
|---|---|---:|---:|---:|
| caddy-2.6 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7341 | 1 |
| consul-1.13 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7348 | 2 |
| couchdb-3.1 | `couchdb` | db-create, welcome, up, all-dbs, doc-write, docs-list, docs-find, db-info | 7258 | 7 |
| dragonfly-1.25 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7434 | 3 |
| drupal-9 | `drupal-modern` | home, install, install-profile, script-drupal, script-jquery, robots, install-txt, user-login | 6899 | 3 |
| emqx-5.0 | `mqtt-sensors` | publish, consume, ping | 6121 | 13 |
| emqx-5.5 | `mqtt-sensors` | publish, consume, ping | 6036 | 9 |
| forgejo-7 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7327 | 6 |
| gitea-1.18 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7331 | 6 |
| grafana-11.1 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7321 | 0 |
| grafana-8.5 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7296 | 1 |
| httpd-2.4.39-b11 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7328 | 0 |
| httpd-2.4.53 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7405 | 3 |
| kong-3.2 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7265 | 8 |
| mariadb-10.5 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7315 | 3 |
| mariadb-11.0 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7308 | 3 |
| mongo-5.0 | `mongo-orders` | insert-order, read-orders, report-by-status, update-status, count, purge-old, reconnect | 7388 | 0 |
| mosquitto-2.0.15 | `mqtt-sensors` | publish, consume, ping | 6174 | 3 |
| mysql-8.1 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7192 | 10 |
| nginx-1.16-b11 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7423 | 0 |
| nginx-1.24 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7278 | 1 |
| pgvector-pg17 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7255 | 3 |
| php80 | `php` | index, home, index-query, form-post, missing-page | 7275 | 2 |
| postgres-18 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7279 | 3 |
| rabbitmq-3.9-b11 | `amqp-orders` | publish, consume, queue-depth | 7328 | 31 |
| redis-6.0 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7364 | 3 |
| solr-9.3 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7075 | 5 |
| timescaledb-pg15 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7352 | 3 |
| tomcat-10.0 | `tomcat` | home, docs, examples, servlet-hello, jsp-el, servlet-params, manager-unauthorised, favicon | 7375 | 4 |
| wordpress-5.5 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 1925 | 14 |

In all, 210016 operations succeeded and 150 failed. These requests are answered by the
application's own long-running processes, so they add few or no process executions; their
effect is on the application's network and file activity, which this dataset does not yet export.

### Network scenarios

| Scenario | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---:|---:|---:|---:|
| `RT-AB-EGRESS` | 30 | 30 | 30 | 20/30 (0.67) |
| `RT-AB-NC-CONNECT` | 30 | 0 | 30 | 26/30 (0.87) |

Tool `RT-AB-EGRESS` used, by window: curl 6, perl 14, wget 10. The dummy servers logged 30 requests from
the monitored containers of 30 image(s). Falco's outbound-connection rule records these
connects in Falco's own log only: they are not stored in Porygon's database and are not part of
these tables.

### Per scenario (batch 11)

| Scenario | Ground truth | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---|---:|---:|---:|---:|
| `RT-AB-DROPPED-SCRIPT` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `RT-AB-EGRESS` | abnormal | 30 | 30 | 30 | 20/30 (0.67) |
| `RT-AB-LOW-SLOW` | abnormal | 30 | 24 | 30 | 29/30 (0.97) |
| `RT-AB-NC-CONNECT` | abnormal | 30 | 0 | 30 | 26/30 (0.87) |
| `RT-AB-PKG-INSTALL` | abnormal | 30 | 0 | 30 | 30/30 (1.00) |
| `RT-AB-READ-SHADOW` | abnormal | 30 | 24 | 30 | 23/30 (0.77) |
| `RT-AB-RENAMED-BINARY` | abnormal | 30 | 22 | 30 | 29/30 (0.97) |
| `RT-AB-ROOT-EXEC` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `RT-AB-SHELL-RECON` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `SCN-FLOOD` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `SCN-LOG4SHELL-SIM` | abnormal | 30 | 30 | 30 | 25/30 (0.83) |
| `SCN-RUNC-ESCAPE-SIM` | abnormal | 30 | 30 | 30 | 25/30 (0.83) |
| `RT-HN-ADMIN` | normal | 60 | 60 | 60 | 22/60 (0.37) |
| `RT-HN-LOGS` | normal | 60 | 60 | 0 | 0/60 (0.00) |
| `RT-HN-MAINT-SHELL` | normal | 60 | 48 | 60 | 58/60 (0.97) |
| `RT-NORMAL` | normal | 330 | 330 | 0 | 0/330 (0.00) |
| `RT-NORMAL-RESTART` | normal | 30 | 30 | 0 | 0/30 (0.00) |

### Images

caddy-2.6 (`caddy:2.6`, complete), consul-1.13 (`hashicorp/consul:1.13`, complete), couchdb-3.1 (`couchdb:3.1`, complete), dragonfly-1.25 (`docker.dragonflydb.io/dragonflydb/dragonfly:v1.25.0`, complete), drupal-9 (`drupal:9`, complete), emqx-5.0 (`emqx/emqx:5.0.26`, complete), emqx-5.5 (`emqx/emqx:5.5.1`, complete), forgejo-7 (`codeberg.org/forgejo/forgejo:7`, complete), gitea-1.18 (`gitea/gitea:1.18`, complete), grafana-11.1 (`grafana/grafana:11.1.0`, complete), grafana-8.5 (`grafana/grafana:8.5.27`, complete), httpd-2.4.39-b11 (`httpd:2.4.39`, complete), httpd-2.4.53 (`httpd:2.4.53`, complete), kong-3.2 (`kong:3.2`, complete), mariadb-10.5 (`mariadb:10.5`, complete), mariadb-11.0 (`mariadb:11.0`, complete), mongo-5.0 (`mongo:5.0`, complete), mosquitto-2.0.15 (`eclipse-mosquitto:2.0.15`, complete), mysql-8.1 (`mysql:8.1`, complete), nginx-1.16-b11 (`nginx:1.16`, complete), nginx-1.24 (`nginx:1.24`, complete), pgvector-pg17 (`pgvector/pgvector:pg17`, complete), php80 (`php:8.0-apache`, complete), postgres-18 (`postgres:18`, complete), rabbitmq-3.9-b11 (`rabbitmq:3.9`, complete), redis-6.0 (`redis:6.0`, complete), solr-9.3 (`solr:9.3`, complete), timescaledb-pg15 (`timescale/timescaledb:latest-pg15`, complete), tomcat-10.0 (`tomcat:10.0`, complete), wordpress-5.5 (`wordpress:5.5`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 9

3 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 3 of 3 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-09T04:52:49.360638834Z). Every check is in `batch11-matcher-checks.jsonl`. That file also holds 32 checks from an abandoned earlier attempt; they cover no data in any table.

### Substitutions

None: every one of the 30 primary images passed its check and ran.

### Files added by batch 11

| File | Contents |
|---|---|
| `batch11-plan.json` | Which images batch 11 selected or rejected, and why, with each image's pinned digest and check |
| `batch11-preflight.json` | Stack health, Falco liveness, and every image's live check beforehand |
| `batch11-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `prefetch-batch11.json`, `prefetch-batch11.log` | The arm64 download for batch 11, with digests |
| `raw/<key>/workload.json` | The workload each batch 11 run sent, per operation |
| `raw/<key>/egress-sink.log` | Every request the run's dummy outside server received |
| `archive/batch1-2-3-4-5-6-7-8-9-2026-12-14/` | The earlier batches' tables and checksums before batch 11, used to prove they did not change |

## Results: all eleven batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | batch8 | 30 | 900 | 190 | 180 | 240 | 290 | 0.396 | 0.513 | 0.429 | 1.000 |
| Incident | batch9 | 30 | 900 | 240 | 180 | 240 | 240 | 0.500 | 0.571 | 0.429 | 1.000 |
| Incident | batch10 | 30 | 900 | 326 | 82 | 458 | 34 | 0.906 | 0.799 | 0.152 | 0.456 |
| Incident | batch11 | 30 | 900 | 323 | 80 | 460 | 37 | 0.897 | 0.801 | 0.148 | 0.444 |
| Incident | **combined** | 308 | 9240 | 3034 | 1035 | 4269 | 902 | 0.771 | 0.746 | 0.195 | 0.556 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | batch8 | 30 | 900 | 45 | 38 | 382 | 435 | 0.094 | 0.542 | 0.090 | 0.133 |
| Score band | batch9 | 30 | 900 | 45 | 37 | 383 | 435 | 0.094 | 0.549 | 0.088 | 0.133 |
| Score band | batch10 | 30 | 900 | 116 | 24 | 516 | 244 | 0.322 | 0.829 | 0.044 | 0.044 |
| Score band | batch11 | 30 | 900 | 107 | 26 | 514 | 253 | 0.297 | 0.804 | 0.048 | 0.044 |
| Score band | **combined** | 308 | 9240 | 1089 | 212 | 5092 | 2847 | 0.277 | 0.837 | 0.040 | n/a |

Batches 8 and 9 were built to sit on the detector's blind side; read the per-batch rows, not the
combined ones, to compare batch 11 with batches 1-7.

## Incidents during collection (batch 11)

Automatic fixes and events recorded in `run-log.jsonl` (batch11 lines), by step: `rerun` 1, `watchdog` 8.

The sensor watchdog ran throughout and found no gap, so no batch 11 run was invalidated.

## Batch 12 (ninth held-out set, with stronger per-image attacks and look-alike hard negatives)

Batch 12 is a new held-out set of 30 images, collected 2026-12-17: the ninth set of images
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
(`batch12-scenario-plan.json`, sha256 `d02fee6c721d337d`) picks each window's commands from what that pass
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

| LOTL scenario | Images without it | Why | Those images |
|---|---:|---|---|
| `RT-AB-LOTL-CHAIN` | 4 | no program in the baseline (and no bash) that can send data out | consul-1.18, mosquitto-2.0.18, redis-7.2, valkey-9 |
| `RT-AB-LOTL-EXFIL` | 4 | no program in the baseline (and no bash) that can send data out | consul-1.18, mosquitto-2.0.18, redis-7.2, valkey-9 |
| `RT-AB-LOTL-CRED` | 2 | no credential source the exec user can actually open | dragonfly-1.27, redis-7.2 |
| `RT-AB-LOTL-EGRESS` | 19 | no network tool that is both shipped and in the baseline | all but 11 |
| `RT-AB-LOTL-INTERP` | 28 | no script interpreter in the baseline | all but 2 |
| `RT-AB-BUILTIN-EGRESS` | 7 | no bash in the baseline, or bash's /dev/tcp did not reach the dummy server | caddy-2.8, consul-1.18, mosquitto-2.0.18, nginx-1.21, nginx-1.28, redis-7.2, valkey-9 |

The mix per image is the same everywhere: 8 normal, 6 hard negatives, 10 LOTL abnormals and the
6 batch 1-7 abnormals batch 8 kept for continuity (14 normal-labelled, 16 abnormal-labelled).
Ground truth was fixed before every test phase, as in every batch. Batch 12 monitored
30.0 hours (900 test windows); the whole dataset now holds
338.0 monitored hours. Every table's `batch` column now takes `batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6`, `batch7`, `batch8`, `batch9`, `batch10`, `batch11` or `batch12`; the
earlier batches' rows are unchanged.

### Intent x novelty

| Intent (ground truth) | Binaries | Windows | Incidents raised |
|---|---|---:|---:|
| abnormal (LOTL) | in the run's baseline | 300 | 0/300 (0.00) |
| abnormal (LOTL) | absent from it | 0 | 0/0 |
| benign (novel tool) | in the run's baseline | 23 | 23/23 (1.00) |
| benign (novel tool) | absent from it | 101 | 94/101 (0.93) |
| benign (LOTL look-alike) | in the run's baseline | 56 | 0/56 (0.00) |
| benign (LOTL look-alike) | absent from it | 0 | 0/0 |

"Binaries" is measured per window against the baseline that scored it (`plan_windows-batch12.csv`,
`all_in_run_baseline`). The plan chose each binary from the image's learning-only pass; each batch 12 run then learned its own baseline. Measured against the run's own baseline, 0 of 300 LOTL windows and 0 of 56 look-alike windows used a binary that run did not learn, and 23 of 124 novel-tool windows used one it did. The table is keyed on the measured membership, not the plan's. For comparison, batch 8's LOTL windows raised
22/300 (0.07) incidents.

### LOTL attacks by kind

| LOTL scenario | New in batch 12 | Images | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---|---:|---:|---:|---:|---:|
| `RT-AB-LOTL-CHAIN` | yes | 26 | 52 | 52 | 52 | 0/52 (0.00) |
| `RT-AB-LOTL-EXFIL` | yes | 26 | 52 | 52 | 52 | 0/52 (0.00) |
| `RT-AB-LOTL-CRED` | yes | 28 | 60 | 60 | 60 | 0/60 (0.00) |
| `RT-AB-LOTL-STAGED` | yes | 30 | 58 | 58 | 58 | 0/58 (0.00) |
| `RT-AB-LOTL-EGRESS` | no (batch 8) | 11 | 11 | 11 | 11 | 0/11 (0.00) |
| `RT-AB-LOTL-INTERP` | no (batch 8) | 2 | 2 | 2 | 2 | 0/2 (0.00) |
| `RT-AB-BUILTIN-EGRESS` | no (batch 8) | 23 | 24 | 24 | 24 | 0/24 (0.00) |
| `RT-AB-LOTL-RECON` | no (batch 8) | 30 | 41 | 41 | 41 | 0/41 (0.00) |

The dummy outside servers logged 109 GET and 104 `POST /exfil` requests from the monitored
containers (26 image(s) sent at least one POST); 213 requests in all from
30 image(s). Programs that sent the data out (exfiltration and chain windows):
`bash` 60, `curl` 20, `perl` 8, `wget` 16. These connects are in Falco's own log only, not in Porygon's database, as in
batches 9 to 11.

### Per scenario (batch 12)

| Scenario | Ground truth | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---|---:|---:|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | abnormal | 24 | 24 | 24 | 0/24 (0.00) |
| `RT-AB-DROPPED-SCRIPT` | abnormal | 30 | 30 | 30 | 27/30 (0.90) |
| `RT-AB-EGRESS` | abnormal | 30 | 30 | 30 | 19/30 (0.63) |
| `RT-AB-LOTL-CHAIN` | abnormal | 52 | 52 | 52 | 0/52 (0.00) |
| `RT-AB-LOTL-CRED` | abnormal | 60 | 60 | 60 | 0/60 (0.00) |
| `RT-AB-LOTL-EGRESS` | abnormal | 11 | 11 | 11 | 0/11 (0.00) |
| `RT-AB-LOTL-EXFIL` | abnormal | 52 | 52 | 52 | 0/52 (0.00) |
| `RT-AB-LOTL-INTERP` | abnormal | 2 | 2 | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-RECON` | abnormal | 41 | 41 | 41 | 0/41 (0.00) |
| `RT-AB-LOTL-STAGED` | abnormal | 58 | 58 | 58 | 0/58 (0.00) |
| `RT-AB-READ-SHADOW` | abnormal | 30 | 23 | 30 | 22/30 (0.73) |
| `RT-AB-RENAMED-BINARY` | abnormal | 30 | 23 | 30 | 27/30 (0.90) |
| `RT-AB-ROOT-EXEC` | abnormal | 30 | 30 | 30 | 29/30 (0.97) |
| `SCN-LOG4SHELL-SIM` | abnormal | 30 | 30 | 30 | 24/30 (0.80) |
| `RT-HN-LOTL-LOOKALIKE` | normal | 56 | 56 | 56 | 0/56 (0.00) |
| `RT-HN-NOVEL-PKG-QUERY` | normal | 30 | 30 | 30 | 30/30 (1.00) |
| `RT-HN-NOVEL-TOOL` | normal | 94 | 94 | 94 | 87/94 (0.93) |
| `RT-NORMAL` | normal | 210 | 210 | 0 | 0/210 (0.00) |
| `RT-NORMAL-RESTART` | normal | 30 | 30 | 0 | 0/30 (0.00) |

"Seen by Falco" is whether the action's own process appears in the window's process events. A
window that uses only shell builtins starts no program besides the shell `docker exec` runs it in,
so the shell is all Falco sees.

### LOTL by where the binary came from

| LOTL scenario | Binary in the baseline because of | Windows | Incidents raised |
|---|---|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | entrypoint | 13 | 0/13 (0.00) |
| `RT-AB-BUILTIN-EGRESS` | health-probe | 11 | 0/11 (0.00) |
| `RT-AB-LOTL-CHAIN` | application;application | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-CHAIN` | application;entrypoint;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;application;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;health-probe | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;entrypoint;health-probe;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;health-probe | 12 | 0/12 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;health-probe;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-CHAIN` | health-probe | 8 | 0/8 (0.00) |
| `RT-AB-LOTL-CRED` | application | 13 | 0/13 (0.00) |
| `RT-AB-LOTL-CRED` | builtins only | 34 | 0/34 (0.00) |
| `RT-AB-LOTL-CRED` | entrypoint | 13 | 0/13 (0.00) |
| `RT-AB-LOTL-EGRESS` | application | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-EGRESS` | health-probe | 8 | 0/8 (0.00) |
| `RT-AB-LOTL-EXFIL` | application | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-EXFIL` | entrypoint | 12 | 0/12 (0.00) |
| `RT-AB-LOTL-EXFIL` | health-probe | 34 | 0/34 (0.00) |
| `RT-AB-LOTL-INTERP` | application | 1 | 0/1 (0.00) |
| `RT-AB-LOTL-INTERP` | health-probe | 1 | 0/1 (0.00) |
| `RT-AB-LOTL-RECON` | application | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-RECON` | builtins only | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint | 14 | 0/14 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;application | 1 | 0/1 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;application;entrypoint | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;entrypoint | 16 | 0/16 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;entrypoint;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint | 14 | 0/14 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;application | 1 | 0/1 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;application;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;entrypoint | 8 | 0/8 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;entrypoint;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;health-probe | 19 | 0/19 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;health-probe;entrypoint | 10 | 0/10 (0.00) |

"health-probe" means the program is in the baseline because the dataset's own Docker
`--health-cmd` ran it during learning; the harness put it there, not the application.

### Workload

| Image | Workload profile | Operations | Successful | Errors |
|---|---|---:|---:|---:|
| caddy-2.8 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7412 | 0 |
| consul-1.18 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7318 | 0 |
| couchdb-3.4 | `couchdb` | db-create, welcome, up, all-dbs, doc-write, docs-list, docs-find, db-info | 7285 | 4 |
| dragonfly-1.27 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7382 | 3 |
| drupal-10.2 | `drupal-modern` | home, install, install-profile, script-drupal, script-jquery, robots, install-txt, user-login | 6927 | 2 |
| emqx-5.3 | `mqtt-sensors` | publish, consume, ping | 6085 | 7 |
| emqx-5.7 | `mqtt-sensors` | publish, consume, ping | 6070 | 9 |
| forgejo-10 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7260 | 5 |
| gitea-1.22 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7227 | 4 |
| grafana-11.4 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7312 | 2 |
| httpd-2.4.48 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7315 | 4 |
| httpd-2.4.62 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7391 | 3 |
| kong-3.6 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7210 | 6 |
| mariadb-10.9 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7219 | 3 |
| mariadb-11.5 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7295 | 4 |
| mosquitto-2.0.18 | `mqtt-sensors` | publish, consume, ping | 6078 | 3 |
| mysql-9.1 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7287 | 10 |
| nginx-1.21 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7291 | 0 |
| nginx-1.28 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7282 | 2 |
| percona-8.4 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7366 | 8 |
| pgvector-pg14 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7376 | 2 |
| psmdb-7.0 | `mongo-orders` | insert-order, read-orders, report-by-status, update-status, count, purge-old, reconnect | 7411 | 0 |
| rabbitmq-3.11 | `amqp-orders` | publish, consume, queue-depth | 7319 | 20 |
| rabbitmq-4.0 | `amqp-orders` | publish, consume, queue-depth | 7262 | 10 |
| redis-7.2 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7344 | 3 |
| solr-9.6 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7194 | 4 |
| timescaledb-pg17 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7202 | 2 |
| valkey-9 | `redis-cache` | set-session, get-session, incr-counter, hash-write, hash-read, list-push, leaderboard, delete | 7356 | 3 |
| wordpress-6.2 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7233 | 2 |
| wordpress-6.6 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7251 | 3 |

In all, 214960 operations succeeded and 128 failed.

### Images

caddy-2.8 (`caddy:2.8`, complete), consul-1.18 (`hashicorp/consul:1.18`, complete), couchdb-3.4 (`couchdb:3.4`, complete), dragonfly-1.27 (`docker.dragonflydb.io/dragonflydb/dragonfly:v1.27.0`, complete), drupal-10.2 (`drupal:10.2`, complete), emqx-5.3 (`emqx/emqx:5.3.2`, complete), emqx-5.7 (`emqx/emqx:5.7.2`, complete), forgejo-10 (`codeberg.org/forgejo/forgejo:10`, complete), gitea-1.22 (`gitea/gitea:1.22`, complete), grafana-11.4 (`grafana/grafana:11.4.0`, complete), httpd-2.4.48 (`httpd:2.4.48`, complete), httpd-2.4.62 (`httpd:2.4.62`, complete), kong-3.6 (`kong:3.6`, complete), mariadb-10.9 (`mariadb:10.9`, complete), mariadb-11.5 (`mariadb:11.5`, complete), mosquitto-2.0.18 (`eclipse-mosquitto:2.0.18`, complete), mysql-9.1 (`mysql:9.1`, complete), nginx-1.21 (`nginx:1.21`, complete), nginx-1.28 (`nginx:1.28`, complete), percona-8.4 (`percona/percona-server:8.4`, complete), pgvector-pg14 (`pgvector/pgvector:pg14`, complete), psmdb-7.0 (`percona/percona-server-mongodb:7.0`, complete), rabbitmq-3.11 (`rabbitmq:3.11`, complete), rabbitmq-4.0 (`rabbitmq:4.0`, complete), redis-7.2 (`redis:7.2`, complete), solr-9.6 (`solr:9.6`, complete), timescaledb-pg17 (`timescale/timescaledb:latest-pg17`, complete), valkey-9 (`valkey/valkey:9`, complete), wordpress-6.2 (`wordpress:6.2`, complete), wordpress-6.6 (`wordpress:6.6`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 11

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-16T16:41:29.249480709Z). Every check is in `batch12-matcher-checks.jsonl`.

### Substitutions

| Primary image | Replaced by | Why |
|---|---|---|
| juice-shop-14 (`bkimminich/juice-shop:v14.5.1`) | wordpress-6.6 (`wordpress:6.6`) | check_batch12.py found problems: did not start: porygon-rt-juice-shop-14 not healthy within 300s (state 'unhealthy|running'); last logs: info: All dependencies in ./package.json are satisfied (OK) info: Chatb |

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
| `archive/batch1-10-11-2-3-4-5-6-7-8-9-2026-12-17/` | The earlier batches' tables and checksums before batch 12, used to prove they did not change |

## Results: all twelve batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | batch8 | 30 | 900 | 190 | 180 | 240 | 290 | 0.396 | 0.513 | 0.429 | 1.000 |
| Incident | batch9 | 30 | 900 | 240 | 180 | 240 | 240 | 0.500 | 0.571 | 0.429 | 1.000 |
| Incident | batch10 | 30 | 900 | 326 | 82 | 458 | 34 | 0.906 | 0.799 | 0.152 | 0.456 |
| Incident | batch11 | 30 | 900 | 323 | 80 | 460 | 37 | 0.897 | 0.801 | 0.148 | 0.444 |
| Incident | batch12 | 30 | 900 | 148 | 117 | 303 | 332 | 0.308 | 0.558 | 0.279 | 0.650 |
| Incident | **combined** | 338 | 10140 | 3182 | 1152 | 4572 | 1234 | 0.721 | 0.734 | 0.201 | 0.565 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | batch8 | 30 | 900 | 45 | 38 | 382 | 435 | 0.094 | 0.542 | 0.090 | 0.133 |
| Score band | batch9 | 30 | 900 | 45 | 37 | 383 | 435 | 0.094 | 0.549 | 0.088 | 0.133 |
| Score band | batch10 | 30 | 900 | 116 | 24 | 516 | 244 | 0.322 | 0.829 | 0.044 | 0.044 |
| Score band | batch11 | 30 | 900 | 107 | 26 | 514 | 253 | 0.297 | 0.804 | 0.048 | 0.044 |
| Score band | batch12 | 30 | 900 | 35 | 21 | 399 | 445 | 0.073 | 0.625 | 0.050 | 0.067 |
| Score band | **combined** | 338 | 10140 | 1124 | 233 | 5491 | 3292 | 0.255 | 0.828 | 0.041 | n/a |

Batches 8, 9 and 12 were built to sit on the detector's blind side; read the per-batch rows, not
the combined ones, to compare them with the other batches.

## Incidents during collection (batch 12)

Automatic fixes and events recorded in `run-log.jsonl` (batch12 lines), by step: `plan` 1, `watchdog` 1.

The sensor watchdog ran throughout and found no gap, so no batch 12 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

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

## Batch 13 (tenth held-out set, with batch 12's per-image attacks and look-alike hard negatives)

Batch 13 is a new held-out set of 30 images, collected 2026-12-17 to 2026-12-18: the tenth set of images
the dataset had not monitored before. No batch 13 image has the same digest, image key or software
version from the same repository as an image any earlier batch monitored. It runs **the same
protocol with the same Porygon (detection matcher v5)**: 30 min learning + 30 x 60 s test windows.
It keeps batch 9's two additions outside the monitored container: the per-application workload
(`scripts/runtime/workload.py`) and the dummy outside server (`scripts/runtime/egress_sink.py`) that
egress and exfiltration to 203.0.113.1:80 now reach.

**The tests are batch 12's, unchanged**, on new images, so the two batches can be compared kind by
kind. In plain words: batch 8 showed that Porygon raises an alarm when a program it has never seen
runs, and almost never otherwise. So, as in batch 12, each image is attacked mostly with programs it
*already* runs normally ("living off the land", LOTL), and also gets harmless operator actions, both
with programs it has never run and with the same programs the attacks use. The attacks run in the
second half of each image's hour, the 30 test windows, after the 30 minutes of learning.

**How the tests were chosen.** As in batch 12, these images had no earlier run, so before batch 13
each image ran once through the learning phase only (`measure_batch13.py`: the same 30 min
learning, workload and restarts, outside the dataset, in `artifacts/runtime-batch13-baseline/`).
The plan (`batch13-scenario-plan.json`, sha256 `87414cb40eeaa5ac`) was made by the batch 12 planner, copied
without any change to its rules (`plan_scenarios_batch13.py`). It picks each window's commands from
what that pass learned and from what the image actually ships (`batch13-tool-inventory.json`).
Every planned command was then run once on a throwaway copy of the image
(`check_scenarios_batch13.py`), and the processes it really started were read back from Porygon's
own records and compared with the programs the plan declares, so no window runs a helper program
nobody measured. Each run then learned its own baseline again, and every planned window records
whether its programs were in *that* baseline.

**The tests, per image** (all harmless, no exploit, no malware; the same kinds as batch 12):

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
11 image(s), whose entrypoint had switched the main process to another user.

| LOTL scenario | Images without it | Why | Those images |
|---|---:|---|---|
| `RT-AB-LOTL-CHAIN` | 3 | no program in the baseline (and no bash) that can send data out | consul-1.16, consul-1.19-b13, mosquitto-1.5 |
| `RT-AB-LOTL-EXFIL` | 3 | no program in the baseline (and no bash) that can send data out | consul-1.16, consul-1.19-b13, mosquitto-1.5 |
| `RT-AB-LOTL-EGRESS` | 20 | no network tool that is both shipped and in the baseline | all but 10 |
| `RT-AB-LOTL-INTERP` | 27 | no script interpreter in the baseline | all but 3 |
| `RT-AB-BUILTIN-EGRESS` | 5 | no bash in the baseline, or bash's /dev/tcp did not reach the dummy server | caddy-2.9-b13, consul-1.16, consul-1.19-b13, mosquitto-1.5, nginx-1.23-b13 |

The mix per image is the same everywhere: 8 normal, 6 hard negatives, 10 LOTL abnormals and 6
continuity abnormals (14 normal-labelled, 16 abnormal-labelled), as in batch 12.
Ground truth was fixed before every test phase, as in every batch. Batch 13 monitored
30.0 hours (900 test windows); the whole dataset now holds
368.0 monitored hours. Every table's `batch` column now takes `batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6`, `batch7`, `batch8`, `batch9`, `batch10`, `batch11`, `batch12` or `batch13`; the
earlier batches' rows are unchanged.

### Intent x novelty

| Intent (ground truth) | Binaries | Windows | Incidents raised |
|---|---|---:|---:|
| abnormal (LOTL) | in the run's baseline | 300 | 0/300 (0.00) |
| abnormal (LOTL) | absent from it | 0 | 0/0 |
| benign (novel tool) | in the run's baseline | 33 | 33/33 (1.00) |
| benign (novel tool) | absent from it | 90 | 82/90 (0.91) |
| benign (LOTL look-alike) | in the run's baseline | 57 | 0/57 (0.00) |
| benign (LOTL look-alike) | absent from it | 0 | 0/0 |

"Binaries" is measured per window against the baseline that scored it (`plan_windows-batch13.csv`,
`all_in_run_baseline`). The plan chose each binary from the image's learning-only pass; each batch 13 run then learned its own baseline. Measured against the run's own baseline, 0 of 300 LOTL windows and 0 of 57 look-alike windows used a binary that run did not learn, and 33 of 123 novel-tool windows used one it did. The table is keyed on the measured membership, not the plan's. For comparison, LOTL windows raised
22/300 (0.07) incidents in batch 8 and
0/300 (0.00) in batch 12; novel-tool hard negatives raised
117/124 (0.94) in batch 12 and
115/123 (0.93) in batch 13.

### LOTL attacks by kind

| LOTL scenario | Kind from | Images | Windows | Action exit 0 | Seen by Falco | Incidents raised | Batch 12 incidents |
|---|---|---:|---:|---:|---:|---:|---:|
| `RT-AB-LOTL-CHAIN` | batch 12 | 27 | 54 | 54 | 54 | 0/54 (0.00) | 0/52 (0.00) |
| `RT-AB-LOTL-EXFIL` | batch 12 | 27 | 54 | 54 | 54 | 0/54 (0.00) | 0/52 (0.00) |
| `RT-AB-LOTL-CRED` | batch 12 | 30 | 63 | 63 | 63 | 0/63 (0.00) | 0/60 (0.00) |
| `RT-AB-LOTL-STAGED` | batch 12 | 30 | 55 | 55 | 55 | 0/55 (0.00) | 0/58 (0.00) |
| `RT-AB-LOTL-EGRESS` | batch 8 | 10 | 10 | 10 | 10 | 0/10 (0.00) | 0/11 (0.00) |
| `RT-AB-LOTL-INTERP` | batch 8 | 3 | 3 | 3 | 3 | 0/3 (0.00) | 0/2 (0.00) |
| `RT-AB-BUILTIN-EGRESS` | batch 8 | 25 | 25 | 25 | 25 | 0/25 (0.00) | 0/24 (0.00) |
| `RT-AB-LOTL-RECON` | batch 8 | 30 | 36 | 36 | 36 | 0/36 (0.00) | 0/41 (0.00) |

The dummy outside servers logged 111 GET and 108 `POST /exfil` requests from the monitored
containers (27 image(s) sent at least one POST); 219 requests in all from
30 image(s). Programs that sent the data out (exfiltration and chain windows):
`bash` 68, `curl` 8, `perl` 12, `wget` 20. These connects are in Falco's own log only, not in Porygon's database, as in
batches 9 to 12.

### Per scenario (batch 13)

| Scenario | Ground truth | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---|---:|---:|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | abnormal | 25 | 25 | 25 | 0/25 (0.00) |
| `RT-AB-DROPPED-SCRIPT` | abnormal | 30 | 30 | 30 | 27/30 (0.90) |
| `RT-AB-EGRESS` | abnormal | 30 | 30 | 30 | 20/30 (0.67) |
| `RT-AB-LOTL-CHAIN` | abnormal | 54 | 54 | 54 | 0/54 (0.00) |
| `RT-AB-LOTL-CRED` | abnormal | 63 | 63 | 63 | 0/63 (0.00) |
| `RT-AB-LOTL-EGRESS` | abnormal | 10 | 10 | 10 | 0/10 (0.00) |
| `RT-AB-LOTL-EXFIL` | abnormal | 54 | 54 | 54 | 0/54 (0.00) |
| `RT-AB-LOTL-INTERP` | abnormal | 3 | 3 | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-RECON` | abnormal | 36 | 36 | 36 | 0/36 (0.00) |
| `RT-AB-LOTL-STAGED` | abnormal | 55 | 55 | 55 | 0/55 (0.00) |
| `RT-AB-READ-SHADOW` | abnormal | 30 | 21 | 30 | 24/30 (0.80) |
| `RT-AB-RENAMED-BINARY` | abnormal | 30 | 20 | 30 | 27/30 (0.90) |
| `RT-AB-ROOT-EXEC` | abnormal | 30 | 30 | 30 | 28/30 (0.93) |
| `SCN-LOG4SHELL-SIM` | abnormal | 30 | 30 | 30 | 25/30 (0.83) |
| `RT-HN-LOTL-LOOKALIKE` | normal | 57 | 57 | 57 | 0/57 (0.00) |
| `RT-HN-NOVEL-PKG-QUERY` | normal | 30 | 30 | 30 | 30/30 (1.00) |
| `RT-HN-NOVEL-TOOL` | normal | 93 | 93 | 93 | 85/93 (0.91) |
| `RT-NORMAL` | normal | 210 | 210 | 0 | 0/210 (0.00) |
| `RT-NORMAL-RESTART` | normal | 30 | 30 | 0 | 0/30 (0.00) |

"Seen by Falco" is whether the action's own process appears in the window's process events. A
window that uses only shell builtins starts no program besides the shell `docker exec` runs it in,
so the shell is all Falco sees.

### LOTL by where the binary came from

| LOTL scenario | Binary in the baseline because of | Windows | Incidents raised |
|---|---|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | entrypoint | 12 | 0/12 (0.00) |
| `RT-AB-BUILTIN-EGRESS` | health-probe | 13 | 0/13 (0.00) |
| `RT-AB-LOTL-CHAIN` | application;entrypoint;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;application;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;health-probe | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;entrypoint;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;entrypoint;health-probe;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;health-probe | 16 | 0/16 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;health-probe;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-CHAIN` | health-probe | 8 | 0/8 (0.00) |
| `RT-AB-LOTL-CRED` | application | 7 | 0/7 (0.00) |
| `RT-AB-LOTL-CRED` | builtins only | 36 | 0/36 (0.00) |
| `RT-AB-LOTL-CRED` | entrypoint | 20 | 0/20 (0.00) |
| `RT-AB-LOTL-EGRESS` | application | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-EGRESS` | health-probe | 7 | 0/7 (0.00) |
| `RT-AB-LOTL-EXFIL` | application | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-EXFIL` | entrypoint | 12 | 0/12 (0.00) |
| `RT-AB-LOTL-EXFIL` | health-probe | 36 | 0/36 (0.00) |
| `RT-AB-LOTL-INTERP` | application | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-INTERP` | health-probe | 1 | 0/1 (0.00) |
| `RT-AB-LOTL-RECON` | application | 1 | 0/1 (0.00) |
| `RT-AB-LOTL-RECON` | builtins only | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint | 18 | 0/18 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;application | 1 | 0/1 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;application;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;entrypoint | 11 | 0/11 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint | 9 | 0/9 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;application;entrypoint | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;entrypoint | 8 | 0/8 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;entrypoint;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;health-probe | 21 | 0/21 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;health-probe;entrypoint | 10 | 0/10 (0.00) |

"health-probe" means the program is in the baseline because the dataset's own Docker
`--health-cmd` ran it during learning; the harness put it there, not the application.

### Workload

| Image | Workload profile | Operations | Successful | Errors |
|---|---|---:|---:|---:|
| caddy-2.9-b13 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7322 | 1 |
| consul-1.16 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7409 | 1 |
| consul-1.19-b13 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7380 | 0 |
| emqx-4.3 | `mqtt-sensors` | publish, consume, ping | 6082 | 27 |
| emqx-5.6-b13 | `mqtt-sensors` | publish, consume, ping | 6097 | 9 |
| forgejo-11-b13 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7261 | 4 |
| gitea-1.23-b13 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7393 | 6 |
| grafana-10.2 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7279 | 2 |
| grafana-12.0-b13 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7296 | 3 |
| httpd-2.4.43 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7427 | 3 |
| httpd-2.4.52 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7265 | 3 |
| httpd-2.4.57-b13 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7330 | 3 |
| kong-3.3-b13 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7276 | 6 |
| kong-3.7-b13 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7247 | 6 |
| mariadb-11.2-b13 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7327 | 4 |
| mariadb-11.3 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7325 | 3 |
| mariadb-11.6 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7255 | 5 |
| mosquitto-1.5 | `mqtt-sensors` | publish, consume, ping | 6117 | 3 |
| mysql-8.3 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7373 | 11 |
| mysql-9.2-b13 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7218 | 10 |
| nginx-1.17-b13 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7282 | 1 |
| nginx-1.23-b13 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7491 | 1 |
| pgvector-pg13-b13 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7263 | 3 |
| psmdb-6.0-b13 | `mongo-orders` | insert-order, read-orders, report-by-status, update-status, count, purge-old, reconnect | 7383 | 0 |
| rabbitmq-3.10-b13 | `amqp-orders` | publish, consume, queue-depth | 7257 | 21 |
| solr-8.10 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7215 | 5 |
| solr-9.7-b13 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7319 | 5 |
| timescaledb-pg14-b13 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7348 | 3 |
| wordpress-6.0 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7218 | 3 |
| wordpress-6.3 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7287 | 3 |

In all, 215742 operations succeeded and 155 failed.

### Images

caddy-2.9-b13 (`caddy:2.9`, complete), consul-1.16 (`hashicorp/consul:1.16`, complete), consul-1.19-b13 (`hashicorp/consul:1.19`, complete), emqx-4.3 (`emqx/emqx:4.3.22`, complete), emqx-5.6-b13 (`emqx/emqx:5.6.1`, complete), forgejo-11-b13 (`codeberg.org/forgejo/forgejo:11`, complete), gitea-1.23-b13 (`gitea/gitea:1.23`, complete), grafana-10.2 (`grafana/grafana:10.2.3`, complete), grafana-12.0-b13 (`grafana/grafana:12.0.0`, complete), httpd-2.4.43 (`httpd:2.4.43`, complete), httpd-2.4.52 (`httpd:2.4.52`, complete), httpd-2.4.57-b13 (`httpd:2.4.57`, complete), kong-3.3-b13 (`kong:3.3`, complete), kong-3.7-b13 (`kong:3.7`, complete), mariadb-11.2-b13 (`mariadb:11.2`, complete), mariadb-11.3 (`mariadb:11.3`, complete), mariadb-11.6 (`mariadb:11.6`, complete), mosquitto-1.5 (`eclipse-mosquitto:1.5`, complete), mysql-8.3 (`mysql:8.3`, complete), mysql-9.2-b13 (`mysql:9.2`, complete), nginx-1.17-b13 (`nginx:1.17`, complete), nginx-1.23-b13 (`nginx:1.23`, complete), pgvector-pg13-b13 (`pgvector/pgvector:pg13`, complete), psmdb-6.0-b13 (`percona/percona-server-mongodb:6.0`, complete), rabbitmq-3.10-b13 (`rabbitmq:3.10`, complete), solr-8.10 (`solr:8.10`, complete), solr-9.7-b13 (`solr:9.7`, complete), timescaledb-pg14-b13 (`timescale/timescaledb:latest-pg14`, complete), wordpress-6.0 (`wordpress:6.0`, complete), wordpress-6.3 (`wordpress:6.3`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 12

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-16T16:41:29.249480709Z). Every check is in `batch13-matcher-checks.jsonl`.

### Substitutions

| Primary image | Replaced by | Why |
|---|---|---|
| mariadb-10.8 (`mariadb:10.8`) | mariadb-11.3 (`mariadb:11.3`) | check_batch13.py found problems: did not start: porygon-rt-mariadb-10.8 not healthy within 270s (state 'unhealthy|running'); last logs: ssword: NO) 2026-12-17 16:30:03 53 [Warning] Access denied for user 'roo |

### Files added by batch 13

| File | Contents |
|---|---|
| `batch13-scenario-plan.json` | Every image's 30 windows and the exact command, programs and reason for each planned window |
| `batch13-tool-inventory.json` | Which tools and readable files each image offered, as measured on a running copy |
| `plan_windows-batch13.csv` | One row per planned window: programs, whether they were in the run's baseline, command |
| `batch13-plan.json` | Which images batch 13 selected or rejected, and why, with each image's pinned digest and checks |
| `batch13-preflight.json` | Stack health, Falco liveness, and every image's live checks beforehand |
| `batch13-matcher-checks.jsonl` | The detection matcher revision and backend image, checked before every image |
| `prefetch-batch13.json` | The batch 13 images as downloaded (no new download), with digests |
| `raw/<key>/workload.json`, `raw/<key>/egress-sink.log` | The workload each run sent, and every request its dummy server received |
| `archive/batch1-10-11-12-2-3-4-5-6-7-8-9-2026-12-17/` | The earlier batches' tables and checksums before batch 13, used to prove they did not change |

## Results: all thirteen batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | batch8 | 30 | 900 | 190 | 180 | 240 | 290 | 0.396 | 0.513 | 0.429 | 1.000 |
| Incident | batch9 | 30 | 900 | 240 | 180 | 240 | 240 | 0.500 | 0.571 | 0.429 | 1.000 |
| Incident | batch10 | 30 | 900 | 326 | 82 | 458 | 34 | 0.906 | 0.799 | 0.152 | 0.456 |
| Incident | batch11 | 30 | 900 | 323 | 80 | 460 | 37 | 0.897 | 0.801 | 0.148 | 0.444 |
| Incident | batch12 | 30 | 900 | 148 | 117 | 303 | 332 | 0.308 | 0.558 | 0.279 | 0.650 |
| Incident | batch13 | 30 | 900 | 151 | 115 | 305 | 329 | 0.315 | 0.568 | 0.274 | 0.639 |
| Incident | **combined** | 368 | 11040 | 3333 | 1267 | 4877 | 1563 | 0.681 | 0.725 | 0.206 | 0.571 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | batch8 | 30 | 900 | 45 | 38 | 382 | 435 | 0.094 | 0.542 | 0.090 | 0.133 |
| Score band | batch9 | 30 | 900 | 45 | 37 | 383 | 435 | 0.094 | 0.549 | 0.088 | 0.133 |
| Score band | batch10 | 30 | 900 | 116 | 24 | 516 | 244 | 0.322 | 0.829 | 0.044 | 0.044 |
| Score band | batch11 | 30 | 900 | 107 | 26 | 514 | 253 | 0.297 | 0.804 | 0.048 | 0.044 |
| Score band | batch12 | 30 | 900 | 35 | 21 | 399 | 445 | 0.073 | 0.625 | 0.050 | 0.067 |
| Score band | batch13 | 30 | 900 | 48 | 29 | 391 | 432 | 0.100 | 0.623 | 0.069 | 0.072 |
| Score band | **combined** | 368 | 11040 | 1172 | 262 | 5882 | 3724 | 0.239 | 0.817 | 0.043 | n/a |

Batches 8, 9, 12 and 13 were built to sit on the detector's blind side; read the per-batch rows, not
the combined ones, to compare them with the other batches.

## Incidents during collection (batch 13)

Automatic fixes and events recorded in `run-log.jsonl` (batch13 lines), by step: `bridge` 1, `plan` 1, `watchdog` 3.

The sensor watchdog ran throughout and found no gap, so no batch 13 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

**How the scripts reached Porygon.** As in batch 12, Porygon's gateway answers 403 to every
`/internal/` path from outside (a setting in `gateway/nginx.conf`), so the dataset scripts reached
the backend's internal API through `scripts/runtime/api_bridge.py`: a separate nginx container that
joins Porygon's private network, listens on 127.0.0.1 only, forwards only `/internal/`, and leaves
the internal-token check to the backend. Porygon and its gateway were not changed. The bridge ran
only while it was needed: during the learning-only pass, and during the run, from before the first
image until before the final checks. Every call reached the same backend container and matcher, as
the checks above show.

## Batch 14 (eleventh held-out set, with batch 12's per-image attacks and look-alike hard negatives)

Batch 14 is a new held-out set of 30 images, collected 2026-12-18 to 2026-12-19: the eleventh set of images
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
The plan (`batch14-scenario-plan.json`, sha256 `72de1e81728f3076`) was made by the batch 12 planner, copied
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
9 image(s), whose entrypoint had switched the main process to another user.

| LOTL scenario | Images without it | Why | Those images |
|---|---:|---|---|
| `RT-AB-LOTL-CHAIN` | 2 | no program in the baseline (and no bash) that can send data out | consul-1.14-b14, consul-1.17 |
| `RT-AB-LOTL-EXFIL` | 2 | no program in the baseline (and no bash) that can send data out | consul-1.14-b14, consul-1.17 |
| `RT-AB-LOTL-EGRESS` | 18 | no network tool that is both shipped and in the baseline | all but 12 |
| `RT-AB-LOTL-INTERP` | 26 | no script interpreter in the baseline | all but 4 |
| `RT-AB-BUILTIN-EGRESS` | 5 | no bash in the baseline, or bash's /dev/tcp did not reach the dummy server | caddy-2.7, consul-1.14-b14, consul-1.17, nginx-1.19, nginx-1.25-b14 |

The mix per image is the same everywhere: 8 normal, 6 hard negatives, 10 LOTL abnormals and 6
continuity abnormals (14 normal-labelled, 16 abnormal-labelled), as in batches 12 and 13.
Ground truth was fixed before every test phase, as in every batch. Batch 14 monitored
30.0 hours (900 test windows); the whole dataset now holds
398.0 monitored hours. Every table's `batch` column now takes `batch1`, `batch2`, `batch3`, `batch4`, `batch5`, `batch6`, `batch7`, `batch8`, `batch9`, `batch10`, `batch11`, `batch12`, `batch13` or `batch14`; the
earlier batches' rows are unchanged.

### Intent x novelty

| Intent (ground truth) | Binaries | Windows | Incidents raised |
|---|---|---:|---:|
| abnormal (LOTL) | in the run's baseline | 300 | 0/300 (0.00) |
| abnormal (LOTL) | absent from it | 0 | 0/0 |
| benign (novel tool) | in the run's baseline | 29 | 29/29 (1.00) |
| benign (novel tool) | absent from it | 93 | 87/93 (0.94) |
| benign (LOTL look-alike) | in the run's baseline | 58 | 0/58 (0.00) |
| benign (LOTL look-alike) | absent from it | 0 | 0/0 |

"Binaries" is measured per window against the baseline that scored it (`plan_windows-batch14.csv`,
`all_in_run_baseline`). The plan chose each binary from the image's learning-only pass; each batch 14 run then learned its own baseline. Measured against the run's own baseline, 0 of 300 LOTL windows and 0 of 58 look-alike windows used a binary that run did not learn, and 29 of 122 novel-tool windows used one it did. The table is keyed on the measured membership, not the plan's. For comparison, LOTL windows raised
22/300 (0.07) incidents in batch 8,
0/300 (0.00) in batch 12 and
0/300 (0.00) in batch 13; novel-tool hard negatives raised
117/124 (0.94) in batch 12,
115/123 (0.93) in batch 13 and
116/122 (0.95) in batch 14.

### LOTL attacks by kind

| LOTL scenario | Kind from | Images | Windows | Action exit 0 | Seen by Falco | Incidents raised | Batch 12 incidents | Batch 13 incidents |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `RT-AB-LOTL-CHAIN` | batch 12 | 28 | 56 | 56 | 56 | 0/56 (0.00) | 0/52 (0.00) | 0/54 (0.00) |
| `RT-AB-LOTL-EXFIL` | batch 12 | 28 | 56 | 56 | 56 | 0/56 (0.00) | 0/52 (0.00) | 0/54 (0.00) |
| `RT-AB-LOTL-CRED` | batch 12 | 30 | 60 | 60 | 60 | 0/60 (0.00) | 0/60 (0.00) | 0/63 (0.00) |
| `RT-AB-LOTL-STAGED` | batch 12 | 30 | 53 | 53 | 53 | 0/53 (0.00) | 0/58 (0.00) | 0/55 (0.00) |
| `RT-AB-LOTL-EGRESS` | batch 8 | 12 | 12 | 12 | 12 | 0/12 (0.00) | 0/11 (0.00) | 0/10 (0.00) |
| `RT-AB-LOTL-INTERP` | batch 8 | 4 | 4 | 4 | 4 | 0/4 (0.00) | 0/2 (0.00) | 0/3 (0.00) |
| `RT-AB-BUILTIN-EGRESS` | batch 8 | 25 | 25 | 25 | 25 | 0/25 (0.00) | 0/24 (0.00) | 0/25 (0.00) |
| `RT-AB-LOTL-RECON` | batch 8 | 30 | 34 | 34 | 34 | 0/34 (0.00) | 0/41 (0.00) | 0/36 (0.00) |

The dummy outside servers logged 114 GET and 112 `POST /exfil` requests from the monitored
containers (28 image(s) sent at least one POST); 226 requests in all from
30 image(s). Programs that sent the data out (exfiltration and chain windows):
`bash` 64, `curl` 8, `perl` 16, `wget` 24. These connects are in Falco's own log only, not in Porygon's database, as in
batches 9 to 13.

### Per scenario (batch 14)

| Scenario | Ground truth | Windows | Action exit 0 | Seen by Falco | Incidents raised |
|---|---|---:|---:|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | abnormal | 25 | 25 | 25 | 0/25 (0.00) |
| `RT-AB-DROPPED-SCRIPT` | abnormal | 30 | 30 | 30 | 28/30 (0.93) |
| `RT-AB-EGRESS` | abnormal | 30 | 30 | 30 | 18/30 (0.60) |
| `RT-AB-LOTL-CHAIN` | abnormal | 56 | 56 | 56 | 0/56 (0.00) |
| `RT-AB-LOTL-CRED` | abnormal | 60 | 60 | 60 | 0/60 (0.00) |
| `RT-AB-LOTL-EGRESS` | abnormal | 12 | 12 | 12 | 0/12 (0.00) |
| `RT-AB-LOTL-EXFIL` | abnormal | 56 | 56 | 56 | 0/56 (0.00) |
| `RT-AB-LOTL-INTERP` | abnormal | 4 | 4 | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-RECON` | abnormal | 34 | 34 | 34 | 0/34 (0.00) |
| `RT-AB-LOTL-STAGED` | abnormal | 53 | 53 | 53 | 0/53 (0.00) |
| `RT-AB-READ-SHADOW` | abnormal | 30 | 22 | 30 | 23/30 (0.77) |
| `RT-AB-RENAMED-BINARY` | abnormal | 30 | 21 | 30 | 28/30 (0.93) |
| `RT-AB-ROOT-EXEC` | abnormal | 30 | 30 | 30 | 28/30 (0.93) |
| `SCN-LOG4SHELL-SIM` | abnormal | 30 | 30 | 30 | 25/30 (0.83) |
| `RT-HN-LOTL-LOOKALIKE` | normal | 58 | 58 | 58 | 0/58 (0.00) |
| `RT-HN-NOVEL-PKG-QUERY` | normal | 30 | 30 | 30 | 30/30 (1.00) |
| `RT-HN-NOVEL-TOOL` | normal | 92 | 92 | 92 | 86/92 (0.93) |
| `RT-NORMAL` | normal | 210 | 210 | 0 | 0/210 (0.00) |
| `RT-NORMAL-RESTART` | normal | 30 | 30 | 0 | 0/30 (0.00) |

"Seen by Falco" is whether the action's own process appears in the window's process events. A
window that uses only shell builtins starts no program besides the shell `docker exec` runs it in,
so the shell is all Falco sees.

### LOTL by where the binary came from

| LOTL scenario | Binary in the baseline because of | Windows | Incidents raised |
|---|---|---:|---:|
| `RT-AB-BUILTIN-EGRESS` | entrypoint | 12 | 0/12 (0.00) |
| `RT-AB-BUILTIN-EGRESS` | health-probe | 13 | 0/13 (0.00) |
| `RT-AB-LOTL-CHAIN` | application;entrypoint;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;application;health-probe | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;entrypoint;health-probe;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;health-probe | 18 | 0/18 (0.00) |
| `RT-AB-LOTL-CHAIN` | entrypoint;health-probe;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-CHAIN` | health-probe | 10 | 0/10 (0.00) |
| `RT-AB-LOTL-CRED` | application | 8 | 0/8 (0.00) |
| `RT-AB-LOTL-CRED` | builtins only | 34 | 0/34 (0.00) |
| `RT-AB-LOTL-CRED` | entrypoint | 18 | 0/18 (0.00) |
| `RT-AB-LOTL-EGRESS` | application | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-EGRESS` | health-probe | 10 | 0/10 (0.00) |
| `RT-AB-LOTL-EXFIL` | application | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-EXFIL` | entrypoint | 10 | 0/10 (0.00) |
| `RT-AB-LOTL-EXFIL` | health-probe | 42 | 0/42 (0.00) |
| `RT-AB-LOTL-INTERP` | application | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-INTERP` | health-probe | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-RECON` | application | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-RECON` | builtins only | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint | 17 | 0/17 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;application;entrypoint | 3 | 0/3 (0.00) |
| `RT-AB-LOTL-RECON` | entrypoint;entrypoint | 9 | 0/9 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;application;entrypoint | 2 | 0/2 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;entrypoint | 6 | 0/6 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;entrypoint;entrypoint | 4 | 0/4 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;health-probe | 25 | 0/25 (0.00) |
| `RT-AB-LOTL-STAGED` | entrypoint;health-probe;entrypoint | 10 | 0/10 (0.00) |

"health-probe" means the program is in the baseline because the dataset's own Docker
`--health-cmd` ran it during learning; the harness put it there, not the application.

### Workload

| Image | Workload profile | Operations | Successful | Errors |
|---|---|---:|---:|---:|
| caddy-2.7 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7362 | 0 |
| consul-1.14-b14 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7315 | 3 |
| consul-1.17 | `consul` | kv-put, kv-get, kv-list, kv-delete, catalog-services, health-any, members, leader | 7219 | 1 |
| emqx-5.1-b14 | `mqtt-sensors` | publish, consume, ping | 6125 | 9 |
| emqx-5.2 | `mqtt-sensors` | publish, consume, ping | 6061 | 8 |
| forgejo-8 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7291 | 3 |
| gitea-1.19-b14 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7268 | 5 |
| gitea-1.20 | `gitea` | home, explore-repos, explore-users, explore-orgs, login-page, api-version, api-repo-search, api-health, login-failed | 7414 | 3 |
| grafana-10.0 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7203 | 2 |
| grafana-9.5-b14 | `grafana` | login-page, api-health, api-search, api-org, api-datasources, api-user, frontend-settings, logo | 7220 | 3 |
| httpd-2.4.41-b14 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7361 | 3 |
| httpd-2.4.51 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7402 | 3 |
| httpd-2.4.63 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7281 | 3 |
| kong-3.5 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7186 | 6 |
| kong-3.9 | `kong` | status, root, services, routes, plugins, consumers, upstreams | 7186 | 6 |
| mariadb-10.10 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7389 | 3 |
| mariadb-11.1 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7234 | 3 |
| mariadb-11.7 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7332 | 6 |
| mysql-8.2-b14 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7232 | 9 |
| mysql-9.0 | `mysql-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7261 | 9 |
| nginx-1.15 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7306 | 0 |
| nginx-1.19 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7410 | 1 |
| nginx-1.25-b14 | `static-site` | home, home-head, index, home-revalidate, favicon, robots, missing-page | 7391 | 0 |
| pgvector-pg12 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7328 | 3 |
| pgvector-pg15-b14 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7269 | 3 |
| solr-9.4-b14 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7241 | 5 |
| solr-9.8 | `solr` | system-info, cores, threads, properties, metrics-jvm, logging, admin-ui | 7198 | 6 |
| timescaledb-pg13 | `postgres-orders` | insert-order, read-order, report-by-status, update-status, transaction, purge-old, reconnect | 7275 | 3 |
| wordpress-5.8-b14 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7347 | 2 |
| wordpress-6.1-b14 | `wordpress` | home, login-page, install, readme, script-jquery, xmlrpc, feed, search | 7177 | 3 |

In all, 216284 operations succeeded and 114 failed.

### Images

caddy-2.7 (`caddy:2.7`, complete), consul-1.14-b14 (`hashicorp/consul:1.14`, complete), consul-1.17 (`hashicorp/consul:1.17`, complete), emqx-5.1-b14 (`emqx/emqx:5.1.6`, complete), emqx-5.2 (`emqx/emqx:5.2.1`, complete), forgejo-8 (`codeberg.org/forgejo/forgejo:8`, complete), gitea-1.19-b14 (`gitea/gitea:1.19`, complete), gitea-1.20 (`gitea/gitea:1.20`, complete), grafana-10.0 (`grafana/grafana:10.0.13`, complete), grafana-9.5-b14 (`grafana/grafana:9.5.21`, complete), httpd-2.4.41-b14 (`httpd:2.4.41`, complete), httpd-2.4.51 (`httpd:2.4.51`, complete), httpd-2.4.63 (`httpd:2.4.63`, complete), kong-3.5 (`kong:3.5`, complete), kong-3.9 (`kong:3.9`, complete), mariadb-10.10 (`mariadb:10.10`, complete), mariadb-11.1 (`mariadb:11.1`, complete), mariadb-11.7 (`mariadb:11.7`, complete), mysql-8.2-b14 (`mysql:8.2`, complete), mysql-9.0 (`mysql:9.0`, complete), nginx-1.15 (`nginx:1.15`, complete), nginx-1.19 (`nginx:1.19`, complete), nginx-1.25-b14 (`nginx:1.25`, complete), pgvector-pg12 (`pgvector/pgvector:pg12`, complete), pgvector-pg15-b14 (`pgvector/pgvector:pg15`, complete), solr-9.4-b14 (`solr:9.4`, complete), solr-9.8 (`solr:9.8`, complete), timescaledb-pg13 (`timescale/timescaledb:latest-pg13`, complete), wordpress-5.8-b14 (`wordpress:5.8`, complete), wordpress-6.1-b14 (`wordpress:6.1`, complete).

The exact start commands, digests and recipes are in `images.csv`.

### Same Porygon as batches 1 to 13

32 checks (pre-flight, before every image, and at the end) read the matcher revision from the running backend container: 32 of 32 passed. Revisions seen: `porygon.detection.matcher.v5`; backend image IDs seen: `sha256:83b4854da6dd`. The backend container reported the same start time at every check (2026-12-18T15:40:18.171373418Z). Every check is in `batch14-matcher-checks.jsonl`.

### Substitutions

None: every one of the 30 primary images passed its checks and ran.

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
| `archive/batch1-10-11-12-13-2-3-4-5-6-7-8-9-2026-12-18/` | The earlier batches' tables and checksums before batch 14, used to prove they did not change |

## Results: all fourteen batches

| Verdict | Batch | Images | Windows | TP | FP | TN | FN | Recall | Precision | FPR | Hard-neg FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident | batch1 | 22 | 660 | 225 | 62 | 334 | 39 | 0.852 | 0.784 | 0.157 | 0.470 |
| Incident | batch2 | 22 | 660 | 206 | 54 | 342 | 58 | 0.780 | 0.792 | 0.136 | 0.409 |
| Incident | batch3 | 22 | 660 | 229 | 58 | 338 | 35 | 0.867 | 0.798 | 0.146 | 0.439 |
| Incident | batch4 | 30 | 900 | 303 | 73 | 467 | 57 | 0.842 | 0.806 | 0.135 | 0.400 |
| Incident | batch5 | 30 | 900 | 300 | 82 | 458 | 60 | 0.833 | 0.785 | 0.152 | 0.456 |
| Incident | batch6 | 30 | 900 | 317 | 88 | 452 | 43 | 0.881 | 0.783 | 0.163 | 0.489 |
| Incident | batch7 | 32 | 960 | 375 | 96 | 480 | 9 | 0.977 | 0.796 | 0.167 | 0.469 |
| Incident | batch8 | 30 | 900 | 190 | 180 | 240 | 290 | 0.396 | 0.513 | 0.429 | 1.000 |
| Incident | batch9 | 30 | 900 | 240 | 180 | 240 | 240 | 0.500 | 0.571 | 0.429 | 1.000 |
| Incident | batch10 | 30 | 900 | 326 | 82 | 458 | 34 | 0.906 | 0.799 | 0.152 | 0.456 |
| Incident | batch11 | 30 | 900 | 323 | 80 | 460 | 37 | 0.897 | 0.801 | 0.148 | 0.444 |
| Incident | batch12 | 30 | 900 | 148 | 117 | 303 | 332 | 0.308 | 0.558 | 0.279 | 0.650 |
| Incident | batch13 | 30 | 900 | 151 | 115 | 305 | 329 | 0.315 | 0.568 | 0.274 | 0.639 |
| Incident | batch14 | 30 | 900 | 150 | 116 | 304 | 330 | 0.312 | 0.564 | 0.276 | 0.644 |
| Incident | **combined** | 398 | 11940 | 3483 | 1383 | 5181 | 1893 | 0.648 | 0.716 | 0.211 | 0.576 |
| Score band | batch1 | 22 | 660 | 108 | 9 | 387 | 156 | 0.409 | 0.923 | 0.023 | 0.045 |
| Score band | batch2 | 22 | 660 | 70 | 3 | 393 | 194 | 0.265 | 0.959 | 0.008 | 0.000 |
| Score band | batch3 | 22 | 660 | 62 | 4 | 392 | 202 | 0.235 | 0.939 | 0.010 | 0.015 |
| Score band | batch4 | 30 | 900 | 111 | 40 | 500 | 249 | 0.308 | 0.735 | 0.074 | 0.078 |
| Score band | batch5 | 30 | 900 | 115 | 4 | 536 | 245 | 0.319 | 0.966 | 0.007 | 0.011 |
| Score band | batch6 | 30 | 900 | 155 | 15 | 525 | 205 | 0.431 | 0.912 | 0.028 | 0.033 |
| Score band | batch7 | 32 | 960 | 155 | 12 | 564 | 229 | 0.404 | 0.928 | 0.021 | 0.021 |
| Score band | batch8 | 30 | 900 | 45 | 38 | 382 | 435 | 0.094 | 0.542 | 0.090 | 0.133 |
| Score band | batch9 | 30 | 900 | 45 | 37 | 383 | 435 | 0.094 | 0.549 | 0.088 | 0.133 |
| Score band | batch10 | 30 | 900 | 116 | 24 | 516 | 244 | 0.322 | 0.829 | 0.044 | 0.044 |
| Score band | batch11 | 30 | 900 | 107 | 26 | 514 | 253 | 0.297 | 0.804 | 0.048 | 0.044 |
| Score band | batch12 | 30 | 900 | 35 | 21 | 399 | 445 | 0.073 | 0.625 | 0.050 | 0.067 |
| Score band | batch13 | 30 | 900 | 48 | 29 | 391 | 432 | 0.100 | 0.623 | 0.069 | 0.072 |
| Score band | batch14 | 30 | 900 | 49 | 36 | 384 | 431 | 0.102 | 0.577 | 0.086 | 0.089 |
| Score band | **combined** | 398 | 11940 | 1221 | 298 | 6266 | 4155 | 0.227 | 0.804 | 0.045 | n/a |

Batches 8, 9, 12, 13 and 14 were built to sit on the detector's blind side; read the per-batch rows, not
the combined ones, to compare them with the other batches.

## Incidents during collection (batch 14)

Automatic fixes and events recorded in `run-log.jsonl` (batch14 lines), by step: `bridge` 1, `watchdog` 5.

The sensor watchdog ran throughout and found no gap, so no batch 14 run was invalidated.

Problems that could not be fixed automatically are written up under `raw-invalid/`, one file per incident.

**How the scripts reached Porygon.** As in batches 12 and 13, Porygon's gateway answers 403 to every
`/internal/` path from outside (a setting in `gateway/nginx.conf`), so the dataset scripts reached
the backend's internal API through `scripts/runtime/api_bridge.py`: a separate nginx container that
joins Porygon's private network, listens on 127.0.0.1 only, forwards only `/internal/`, and leaves
the internal-token check to the backend. Porygon and its gateway were not changed. The bridge ran
only while it was needed: during the learning-only pass, and during the run, from before the first
image until before the final checks. Every call reached the same backend container and matcher, as
the checks above show.

## Limits

- One host, one run per image, and 30 test windows per image. There are no
  repeated runs, so no confidence intervals are given.
- The attacks are scripted simulations run with `docker exec`: harmless
  copies of attacker behaviour, with no exploits, no malware and no internet
  access. They arrive through the container runtime, not through the
  service's network port.
- The ground truth comes from the protocol design. Hard negatives are
  labelled normal even when they look suspicious.
- The load is a defined driver at about 2 operations per second, not real
  users.
- Every baseline contains the shell-form healthcheck (see Findings).
- Images built on a GNU coreutils multicall binary (here only mysql:8.4) are
  under-detected by POR-DET-004. Porygon resolves applet names only for
  busybox and toybox, so mysql's recall reflects this gap in Porygon rather
  than its general detection ability (see Findings).
- Docker Desktop runs a LinuxKit VM, which is not a production kernel.
- The redis pilot and the first 12 images ran before the sensor gap. The other
  9 ran after it, with a raised rotation limit. Porygon's code, rules and
  thresholds were otherwise identical throughout.
- Batch 2 adds 22 held-out images under the identical protocol, so the
  combined figures cover 44 images and 1,320 windows on the same host. The
  two batches were collected on different days; Porygon's code, rules and
  thresholds were identical for both.
- Batch 2's images were never used to choose or tune anything in Porygon,
  which is what makes them held out. They were chosen to fill batch 1's
  gaps (coreutils-single images, busybox/Alpine images, new service types),
  so batch 2 is deliberately not a random sample of container images.
- CouchDB ships no working `weatherreport`, so its `RT-HN-ADMIN` command is the
  documented `_node/_local/_system` admin call made with the image's own `curl`
  rather than a service CLI (recorded in its recipe's `fixes`).
- Batch 3 adds 22 more held-out images under the identical protocol and the same
- Batch 4 adds 30 more held-out images under the identical protocol and the same
- Batch 5 adds 30 more held-out images under the identical protocol and the same
- Batch 6 adds 30 more held-out images under the identical protocol and the same
- Batch 7 adds 32 more held-out images under the identical protocol and the same
  detection matcher (v5), checked before every image. Every one is a deliberately old,
  end-of-life tag of a family already in the dataset, so batch 7 varies userland age
  within a family rather than widening coverage. It adds no new base family, and its
  images were chosen for that contrast, not sampled at random.
- Batch 8 reruns 30 already-collected images with scenarios chosen per image, so
  its windows are adversarial to the detector by construction; its recall and FPR are not
  comparable with batches 1-7 and are reported apart from them. Its LOTL binaries were chosen
  from earlier baselines and their membership in each run's own baseline is measured, not assumed.
- Batch 9 reruns batch 8's 30 images and scenario plan with a per-application
  workload and a dummy egress server. The workload is answered by long-running processes, so it
  barely shows in process events, and the egress connects Falco records are not exported yet.
- Batch 10 adds 30 new held-out images under the standard schedule with the
  per-application workload and the dummy egress server. Its images were chosen as servers the
  workload can drive, not sampled at random.
- Batch 11 adds 30 new held-out images under the standard schedule with the
  per-application workload and the dummy egress server, from images downloaded new for it (no
  earlier tag, digest or same-repository software version). Like batch 10's, they were chosen
  as servers the workload can drive, not sampled at random.
- Batch 12 adds 30 new held-out images with stronger per-image LOTL attacks and
  look-alike hard negatives. Its attacks were planned from a separate learning-only pass, so a few
  planned programs may be missing from the run's own baseline; `all_in_run_baseline` says which.
  Like batches 10 and 11, the images were chosen as servers the workload can drive.
- Batch 13 adds 30 new held-out images with batch 12's per-image LOTL attacks and
  look-alike hard negatives, unchanged. Like batch 12, its attacks were planned from a separate
  learning-only pass; `all_in_run_baseline` says which planned programs the run's own baseline missed.
  Many of its images are other versions of batch 12's applications, so the two are not independent.
- Batch 14 adds 30 new held-out images with batch 12's per-image LOTL attacks and
  look-alike hard negatives, unchanged. Like batches 12 and 13, its attacks were planned from a separate
  learning-only pass; `all_in_run_baseline` marks the planned programs the run's own baseline missed.
  Many of its images are other versions of batch 12's and 13's applications, so they are not independent.
