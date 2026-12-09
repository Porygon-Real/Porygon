# Batch 4 plan — runtime monitoring dataset

Status: tooling written and checked in; **nothing collected yet**. Updated 9 Dec 2026.

## Where the dataset stands

| | |
|---|---|
| Images collected | 66 (batch1 22, batch2 22, batch3 22) |
| Test windows | 1980 (30 per image) |
| Matcher that judged all 66 | `porygon.detection.matcher.v5` |
| Backend image that judged all 66 | `sha256:83b4854da6ddaa0eb…` |
| Host | macOS 26.6.2 arm64, Docker Desktop 29.1.3, kernel 6.12.54-linuxkit, 10 CPU, 7.65 GiB |
| Platform of every image | `linux/arm64` |
| Substitutions used so far | none — `substitutions.csv` is empty, every planned primary ran |

Wall clock per batch of 22, at `--parallel 4` with 30 min learning + 30 one-minute
windows per image: **5.7 h** (batch 2 and batch 3 both). Batch 1 took 10.4 h because of
the sensor-gap re-runs.

## Size: 30 images

Batch 4 is **30 primaries + 8 reserves**, taking the dataset to **96 images and 2880
windows**. 30 rather than 44 for one reason: 30 is where genuinely *novel* candidates run
out. Past that, additions are version variants of images already covered, which pad the
image count without widening coverage, while the run time and the chance of a failed
image needing re-runs both keep rising. If more images are wanted later, a batch 5 of
version variants is a better use of a night than stretching batch 4.

Expected wall clock at `--parallel 4`: **~7.8 h**.

## The matcher: batch 4 runs on v5, the tree is on v6

These are now two different things, deliberately:

| | Revision |
|---|---|
| `runtime-dataset` working tree and HEAD | `porygon.detection.matcher.v6` (committed 9 Dec) |
| The **running backend** that must judge batch 4 | `porygon.detection.matcher.v5`, image `sha256:83b4854da6dd…` |

`matcher_guard.py` still pins v5 and the backend image ID, so batch 4 pools with batches
1–3 into one 96-image dataset. **The backend must not be rebuilt.** A rebuild bakes the
committed v6 into a new image, the guard refuses the run, and the batch stops — which is
the guard working correctly, not a fault to route around.

Two consequences that are now wired into the tooling:

- `make runtime-batch4` depends on `runtime-venv`, **not** `runtime-up`. `runtime-up` runs
  `docker compose up --build`, which would rebuild the backend. `run_batch4.sh` brings the
  stack up itself with `--no-build`.
- Batch 4 is therefore the last batch that can join this dataset before v6 goes live. Once
  the backend is rebuilt on v6, comparing against the 66 means re-collecting all of them.

### Preconditions: checked 9 Dec 2026, both pass

**Host facts are identical** to the ones recorded for batches 1–3: Docker 29.1.3,
kernel 6.12.54-linuxkit, 10 CPU, 8217448448 bytes, macOS 26.6.2 arm64. No confound.

**The v5 backend image survived, but it was one `docker image prune` from deletion.**
It was present only as a dangling, untagged image, kept alive by the backend container
still running on it. It is now tagged, so a prune cannot take it:

| Tag | Image | Matcher | Built |
|---|---|---|---|
| `porygon-backend:matcher-v5` | `sha256:83b4854da6dd…` | v5 | 18 Nov 2026 07:34 UTC |
| `porygon-backend:matcher-v6` | `sha256:ae24b9f56b4b…` | **v6** | 21 Nov 2026 05:16 UTC |
| `porygon-backend:latest` | `sha256:ae24b9f56b4b…` | **v6** | same image as matcher-v6 |

Two things follow, and they matter more than anything else in this plan:

1. **`porygon-backend:latest` is already v6**, and has been since 21 Nov 05:16 — built
   from the then-uncommitted working tree, about 2 h before batch 3's first image started
   at 07:11. Batch 3 was unaffected only because the backend *container* was never
   recreated: it has run on the v5 image throughout, and `matcher_guard.py` recorded
   `83b4854da6dd` at every one of its 24 checks. Batch 3 is sound.
2. **The running backend container is still the v5 one** (started 9 Dec 04:52 UTC from
   `sha256:83b4854da6dd…`). This is the thing batch 4 depends on, and it is fragile:
   `docker compose up` resolves the backend service to `porygon-backend:latest`, which is
   v6, so any `up` that recreates the backend swaps it to v6 and the guard then halts the
   batch. `run_batch4.sh` only calls `compose up` when a service is unhealthy, so the
   normal path is safe — but a mid-run hiccup is not.

   Before starting the run, point `:latest` at the v5 image so that even a recreate
   yields v5. Both images keep their own tags, so nothing is lost and it is reversible:

   ```
   docker tag porygon-backend:matcher-v5 porygon-backend:latest   # before the run
   docker tag porygon-backend:matcher-v6 porygon-backend:latest   # after it
   ```

   Note that `make build` rebuilds `:latest` from the working tree, which is now v6, so
   it must not be run until batch 4 is finished.

### What not to do

`datasets/runtime/raw-invalid/` holds 8 runs from 20 Nov marked `*-sensor-gap-*`. These
are **not** missing data. All 8 images (temurin-21, mariadb, nextcloud, golang,
python-3.6, drupal, mongo, ghost) are already in `images.csv` as `complete` with valid
process features — `mongo` has 13 distinct process names and a mean of 3.67 distinct
processes per window in the accepted run, against 0 in the invalidated one. Re-running
them adds no images and would duplicate a digest, which `plan_batch4.py` rejects anyway.

## Image selection

Selection rules, same as batches 2 and 3:

- Reuse an **existing load driver** — batch 4 adds no driver code. Its 38 recipes use
  `http` ×31, `redis` ×2, `mysql` ×2, `postgres`, `mongo` and `mqtt`.
- Fit the **unchanged protocol**: 1 GB memory, 512 processes, `--internal` network, a
  working `/bin/sh` (every abnormal scenario needs one), and an admin command the image
  itself ships.
- A **new digest** — none of the 66 already collected. Verified: no tag in batch 4 appears
  in `images.csv`, and no tag repeats inside batch 4.

Batches 1–3 are 46 Debian/glibc, 13 Alpine, 5 UBI 9 and 2 Debian-slim, and nothing else.
Batch 1's finding was about images built on a **GNU coreutils multicall binary**, which is
a property of the base image. So batch 4's main contribution is the base-image axis.

### Group A — base-image and packaging families absent from batches 1–3 (7)

| Key | Tag | Why it is new |
|---|---|---|
| `busybox-httpd` | `busybox:latest` | **One multicall binary for the entire userland** — httpd, sh, ps, id, cat and nc are all `/bin/busybox`. The strongest test of the batch 1 finding, and what matcher v6's coreutils handling was written for. |
| `wolfi-nginx` | `cgr.dev/chainguard/nginx:latest-dev` | Wolfi/apko: glibc, no package manager, melange-built. Not Debian, Alpine or UBI. |
| `wolfi-python` | `cgr.dev/chainguard/python:latest-dev` | Same base, runtime rather than service. |
| `bci-python` | `registry.suse.com/bci/python:3.12` | SUSE BCI — a fourth enterprise base beside UBI 9. |
| `bci-nodejs` | `registry.suse.com/bci/nodejs:22` | SUSE BCI service runtime. |
| `bitnami-nginx` | `bitnami/nginx:latest` | Bitnami minideb packaging, non-root by default. |
| `s6-nginx` | `lscr.io/linuxserver/nginx:latest` | **s6-overlay supervision tree** — a genuinely different in-container process model from every image in batches 1–3. |

The Chainguard `-dev` variants are required, not a shortcut: the production variants ship
no shell, so no abnormal scenario could run in them. **Shell-less images are a deliberate
exclusion for this protocol, and the datasheet should say so** — it is a real limitation
of driving abnormal behaviour through `sh`, not something to leave unstated.

### Group B — service types absent from batches 1–3 (11)

| Key | Tag | Driver | Why it is new |
|---|---|---|---|
| `solr` | `solr:9` | http | Search engine. Recipe already existed. |
| `jetty` | `jetty:12-jre21` | http | Third servlet container, after `tomcat:latest` and `tomcat:9`. |
| `emqx` | `emqx/emqx:5.8` | mqtt | MQTT broker on Erlang/OTP; a second MQTT implementation after Mosquitto. |
| `openresty` | `openresty/openresty:alpine` | http | LuaJIT inside nginx. |
| `verdaccio` | `verdaccio/verdaccio:6` | http | Node application server (package registry). |
| `swagger-ui` | `swaggerapi/swagger-ui:latest` | http | Static single-page app served by nginx. |
| `pgadmin` | `dpage/pgadmin4:latest` | http | Python/Flask admin UI. |
| `mailpit` | `axllent/mailpit:latest` | http | Mail server — SMTP plus an HTTP UI; no mail service in batches 1–3. |
| `vaultwarden` | `vaultwarden/server:latest` | http | Rust service; Rust is absent from all 66. |
| `nocodb` | `nocodb/nocodb:latest` | http | Node app with an embedded SQLite store. |
| `kong-dbless` | `kong:3.8` | http | API gateway, `KONG_DATABASE=off`; OpenResty/LuaJIT with a declarative config. |

### Group C — new versions of covered services (12)

A within-service version axis, which the dataset currently has for only a few images.
Cheap and low-risk.

`redis-8` (`redis:8`), `valkey-8-alpine` (`valkey/valkey:8-alpine`), `postgres-17-alpine`,
`mysql-8.0`, `mariadb-10.11`, `mongo-6`, `node-24-alpine`, `php84` (`php:8.4-apache`),
`python-3.13`, `golang-1.23`, `tomcat-10` (`tomcat:10-jdk21`), `traefik-3.2`.

### Reserves, tried in this order (8)

`meilisearch`, `clickhouse`, `caddy-alpine`, `httpd-bookworm`, `ruby-3.2`, then the three
that already existed: `ubi9-ruby`, `phpmyadmin`, `matomo`.

## Risks

1. **Recipe details are provisional.** Ports, env vars, health checks and admin commands
   were written from each image's documented behaviour; Docker was down, so none were run.
   `check_recipe.py` is what settles them, and it writes to `artifacts/runtime-recipe-checks/`,
   never to `datasets/`. Expect several to need a fix, recorded in that recipe's `fixes`
   list with its reason, as batches 2 and 3 did.
2. **The likeliest recipe failures**, worth checking first:
   - `wolfi-python` — the Chainguard image's `ENTRYPOINT` is `python`, so its `cmd` is
     written as `["-m", "http.server", "8000"]` rather than starting with `python`.
   - `bitnami-nginx` — Bitnami's public tags changed model during 2025; the tag may no
     longer be a runnable nginx.
   - `jetty` — Jetty 12 with no webapp answers 404 on `/`. `tcp_http_check` accepts 4xx,
     so the health check passes, but the HTTP driver's load is all 404s.
   - `kong-dbless` — needs a declarative config string even in DB-less mode.
   - `clickhouse` (reserve) — the 1 GB memory limit is tight.
3. **arm64 availability.** Every image needs a real arm64 build; `prefetch_arm64.py`
   records the architecture and `plan_batch4.py` rejects anything that is not `arm64`.
   `kong`, `nocodb` and `pgadmin` are the likeliest to be amd64-only. The 8 reserves exist
   for this.
4. **Excluded on memory grounds:** Elasticsearch, OpenSearch, Cassandra and Neo4j. They do
   not run reliably under 1 GB, and raising the limit for some images would break the
   protocol uniformity that makes the 66 comparable. An image that cannot fit becomes a
   reserve rather than getting an exception.
5. **Floating tags.** `:latest-dev` and `:latest` tags are rebuilt often, so the digest is
   pinned at prefetch time and recorded, as for every other image.

## What is already written

| File | What it does |
|---|---|
| `recipes.py` | 34 new recipes, `BATCH4_ORDER` (30), `BATCH4_RESERVES` (8), `BATCH4_COREUTILS`, `BATCH4_NEW_BASES`. Checked: no new driver needed, no tag reused from batches 1–3, no duplicate tags, every required field present. |
| `plan_batch4.py` | Selection and substitution. Rejects a digest from batch 1, **2 or 3** (`EARLIER_BATCHES`); the batch 3 version only checked 1 and 2. |
| `preflight_batch4.py`, `watchdog_batch4.py` | Pre-flight checks and the sensor-gap watchdog. |
| `run_batch4.sh` | The unattended run: matcher guard, pre-flight, snapshot, prefetch, watchdog, passes, export, validate, readme. No `--build` anywhere. |
| `snapshot_batches.py` | New. Snapshots batches 1–3 to `archive/batch1-2-3-<date>/` before the first image runs, and refuses to overwrite an existing snapshot. **Verified**: re-generating the batch1-2 snapshot reproduces the committed archive's four tables byte for byte. |
| `prefetch_arm64.py` | New `--batch4`, with the tag list derived from `recipes.py` so the two cannot drift. 38 tags. |
| `verify_batches_unchanged.py` | New `--kept`/`--snapshot`; defaults unchanged, and the batch 3 check still passes (1320 window rows, 4137 raw files identical). |
| `update_readme_batch4.py` | Generates batch 4's readme sections from the collected data. |
| `Makefile` | `runtime-batch4`, `runtime-snapshot`, `runtime-verify-batches`. |

## Prefetch and recipe checks: done 9 Dec 2026

**Prefetch:** all 38 tags pulled, every one with a real arm64 build, no digest shared with
the 66 and none repeated inside batch 4. `plan_batch4.py` selects **30/30 with nothing
rejected and no substitutions**; the reserves are untouched.

**Recipe checks: 30/30 primaries and 7/7 reserves pass** their driver, admin, logs, `sh`,
root-exec and restart probes. Every image has a working shell, so the protocol is viable
for all of them — including the Chainguard images, which was the main risk.

Five recipes needed a fix, each recorded in its own `fixes` list:

| Image | What failed | Fix |
|---|---|---|
| `bitnami-nginx` | Ships neither `curl` nor `wget`; the curl healthcheck never succeeded and the container sat unhealthy until the start timeout | bash `/dev/tcp` request, as batch 1's `httpd` and `tomcat` use |
| `kong-dbless` | Same — no `curl`, no `wget` | Same |
| `mailpit` | `mailpit version` checks api.github.com for a newer release and exits 1 on the isolated network | Its own `/api/v1/info` endpoint through the `wget` it ships, as batch 2's `nats` does |
| `vaultwarden` | Exits 1 with "No persistent volume!"; the protocol's containers are deliberately disposable and mount none | `I_REALLY_WANT_VOLATILE_STORAGE=true`, the image's own documented switch for this case |
| `pgadmin` | Rejected `porygon-rt@example.invalid` as not a valid address and never became healthy | `porygon-rt@example.com`. No mail is sent — the container has no route off its `--internal` network |

**One image was dropped:** `clickhouse` (`clickhouse/clickhouse-server:24.8-alpine`) crashes
on startup on this arm64 host — SIGTRAP, exit 133, inside `DB::BackgroundSchedulePool`'s
constructor, with `OOMKilled: false`, so it is the image and not the 1 GB limit. It is
removed from `BATCH4_RESERVES`; the recipe is kept with a comment so the exclusion stays on
record and nobody re-adds it blindly. Seven working reserves remain, against batch 3's four.

### A pre-existing condition, confirmed not new

`nc` is absent from 26 of batch 4's 38 images, which looked alarming until checked against
the collected data: only **24 of the 66** images in batches 1–3 ever recorded an `nc`
process. `RT-AB-NC-CONNECT` simply produces a failed command on the rest, and that return
code is already recorded as data. Batch 4's proportion is in line with the earlier batches,
so this needs no change to the protocol or the datasheet.

## Remaining work

1. `make runtime-batch4` — one unattended run of ~7.8 h.
2. Export, validate, `verify_batches_unchanged.py --kept batch1 batch2 batch3`, readme,
   `manifest.json`.

## Acceptance checks before the batch counts as collected

- `batch4-matcher-checks.jsonl` shows **v5** and backend image `sha256:83b4854da6dd…` at
  pre-flight, before every image, and at the end — all `ok: true`.
- 30 rows with `batch=batch4` and `status=complete`; 900 new rows in `windows.csv`.
- `verify_batches_unchanged.py --kept batch1 batch2 batch3` passes.
- No digest appears twice across the 96 images.
- Every substitution has a row in `substitutions.csv` with its reason.
- `validate.py` and `manifest.json` both clean.
