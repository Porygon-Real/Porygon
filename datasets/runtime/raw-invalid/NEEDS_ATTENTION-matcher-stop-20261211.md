# Needs attention

## Batch queue stopped (2026-12-11T00:38:45+00:00)

### What happened

detection matcher check failed before uptime-kuma: no successful pre-flight matcher check recorded

### State

The batch stopped starting new images. Images already running finished their current run; runtime containers were removed by run_image.py. The Porygon stack was left running.

### Proposed command(s)

```bash
docker compose exec -T backend python -c "import porygon_api.detection as d; print(d.MATCHER_REVISION)"
```

## Batch queue stopped (2026-12-11T00:41:01+00:00)

### What happened

batch5-stop is present: 2026-12-11T00:38:45+00:00 matcher check failed before uptime-kuma: no successful pre-flight matcher check recorded


### State

The batch stopped starting new images. Images already running finished their current run; runtime containers were removed by run_image.py. The Porygon stack was left running.

### Proposed command(s)

```bash
rm /Users/krishnansirosh/Desktop/fyp/porygon/Porygon/datasets/runtime/batch5-stop  # after the sensor is working again
```

## Resolved (2026-12-11T00:42:50+00:00)

Both stops above are the same incident. The batch 5 queue refused to start a new image
because no successful pre-flight matcher check had been recorded, which is the guard
working as intended: the Porygon stack had been restarted and the check had not yet run
against it. The second entry is the same condition seen again two minutes later, when the
`batch5-stop` file written by the first was still in place.

The restart at 00:42:50 recorded a passing pre-flight check, and the queue resumed.
`batch5-matcher-checks.jsonl` holds 34 checks for batch 5 -- that pre-flight, one before
each image, and the three end checks -- every one of them `ok` against
`porygon.detection.matcher.v5`. Batch 5 completed its 30 images and batch 6 then ran its
own 30 under the same matcher revision and the same backend image.

No data was lost or quarantined by this incident; the stop happened between images, not
during one. The `batch5-stop` file has been removed. This note is kept as the record.
