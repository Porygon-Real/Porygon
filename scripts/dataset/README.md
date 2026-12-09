# Daily vulnerability dataset

Collects a genuine, daily container-image vulnerability dataset with Porygon's own scanner. See [datasheet.md](datasheet.md) for what the data is and its limits.

## Each collection day (Wed 18 – Sun 22 Nov 2026)
1. Open Docker Desktop and keep the Mac awake and plugged in.
2. From the repo root:
   ```bash
   make dataset-day
   ```
   This starts the scanning services, scans the day's 12 images, exports to `datasets/vuln-daily/<date>/`, validates, and stops the services. It takes 30–90 min, mostly image downloads.
3. Read the last lines: `Validation passed`, or the list of problems. If an image failed, run `make dataset-day` again; finished images are skipped.

**Optional, the night before:** `make dataset-prefetch` downloads the next day's images (only Docker Desktop needs to be open). The scanning day still re-pulls every image, so anything rebuilt overnight is fetched fresh; `images.csv` records `pull_result` (`already_current` or `downloaded`).

Never run `make reset` during the collection week: it deletes Porygon's database volume.

## After the last day
```bash
make dataset-build
```
This writes `datasets/vuln-daily/combined/` (all days, `changes.csv`, `summary.json`, `readme.md`).

## Swapping a fixed image
If a fixed image shows no meaningful change after day 2, add an entry to `substitutions` in `panel.json`, for example:
`{"replaced": "ruby:latest", "replacement": "postgres:latest", "effective_date": "2026-11-20", "reason": "no change on days 1-2"}`.
Then note it in the datasheet.

## Scripts
| Script | Purpose |
|---|---|
| `daily_scan.py` | pull → register → scan via Porygon → status.json (`--only TAG` for one image, `--date` for a specific day) |
| `export_day.py` | raw reports + images/findings/intel CSVs + manifest |
| `validate.py` | integrity checks (exit 1 on any problem) |
| `build_dataset.py` | combine days, compute day-over-day changes |
| `prefetch.py` | download a day's images ahead of time (default: tomorrow); log in `datasets/vuln-daily/prefetch/` |
