# Porygon Daily Container-Image Vulnerability Dataset — Datasheet

## What it is
Daily vulnerability scans of public Docker Hub images, collected with Porygon's scanner service (Trivy, enriched with FIRST EPSS and CISA KEV). Each collection day scans 12 images:
- **Fixed panel (5 images).** Rescanned every day, to observe how an image's vulnerability picture changes over time.
- **Rotating panel (7 images).** New images each day, never repeated, for breadth.

The image list is in `scripts/dataset/panel.json`. Any substitution of a fixed image is recorded there and below.

## Collection method
For each image and day (`scripts/dataset/daily_scan.py`):
1. `docker pull --platform linux/amd64 <tag>`; record the resolved repository digest and image ID.
2. `docker create` a container that is never started (network `none`), so Porygon's collector records the image identity.
3. Request a Porygon scan with `scan_reference = daily-<date>`, so the same digest is genuinely rescanned each day.
4. Porygon's scanner runs Trivy 0.72.0 (`--scanners vuln --list-all-pkgs`), converts the report to CycloneDX, and fetches EPSS (api.first.org) and the CISA KEV catalog. The backend then stores the report, SBOM, findings and intel.
   Trivy's time limit was 900 s on day 1. On day 2 (2026-11-19), tomcat:latest, the first Java image, hit that limit: on the arm64 host, amd64 images run under emulation. From then on the dataset run uses 3600 s. The limit only decides whether a scan finishes; it does not change any finding. Failed attempts stay in `status.json` under `previous_attempts`.
5. `scripts/dataset/export_day.py` exports that day's data. Raw Trivy reports and SBOMs are read from Porygon's database and checked against the SHA-256 Porygon recorded at ingest.

## Files (per day: `datasets/vuln-daily/<date>/`; all days: `combined/`)
| File | Grain | Notes |
|---|---|---|
| `images.csv` | one row per panel image | Includes failed pulls/scans with the error text. `os_eosl` = Trivy flagged the OS as end-of-life |
| `findings.csv` | one row per vulnerability entry in the raw Trivy report | Includes non-CVE IDs (GHSA, etc.; see `id_type`). Porygon's backend stores only the CVE subset; counts are cross-checked |
| `intel.csv` | one row per CVE seen that day | EPSS and KEV values as fetched that day; empty = not returned by the source |
| `raw/` | one file set per scan | Untouched Trivy JSON, CycloneDX SBOM, Porygon scan record |
| `manifest.json` | per day | Trivy version, Trivy DB `UpdatedAt`, KEV catalog version, SHA-256 of every file |
| `combined/changes.csv` | fixed image × consecutive day pair | Meaningful changes; definitions in `scripts/dataset/build_dataset.py` |

Stable keys for later ML use: `image_key` (tag), `image_digest`, `scan_id`, `vulnerability_id`, `package_name`, `target`. For any train/test split, **split by `image_key`**, since fixed images appear on every day.

## Integrity guarantees
- No synthetic, simulated, imputed or hand-edited values. Missing values stay empty.
- `validate.py` checks:
  - every panel image has a record;
  - finding rows equal the raw Trivy entry count;
  - CVE rows equal Porygon's stored finding count;
  - every CVE has an intel row fetched on the collection day;
  - manifest checksums match;
  - no rotating image repeats;
  - every fixed image appears daily.

## Known limits (stated plainly)
- **Short window.** Five collection days. Few KEV additions and only a handful of digest changes are expected.
- **Kernel-header noise.** Debian images ship `linux-libc-dev`, which Trivy matches against thousands of Linux kernel CVEs. Those headers are not a running kernel. In `python:3.8` on day 1 they made up about 56% of all entries. Analyses should report results with and without this package.
- **One platform.** linux/amd64 builds only, scanned on an arm64 macOS host (Docker Desktop). arm64 builds of the same tags may differ.
- **Scanner coverage.** Results reflect Trivy's database on that day. End-of-life OS images may be under-reported.
- **Static only.** No runtime execution or reachability data; containers were never started.
- **Point-in-time intel.** Porygon keeps only the latest EPSS/KEV value per CVE, so each day's `intel.csv` is the only record of that day's values.
- **Collector.** Single student researcher, one host. Not independently replicated.

## Sources and licences
- Images: Docker Hub official images (each under its own licence; only metadata and scan results are redistributed).
- Vulnerability data: Trivy DB (aquasecurity; aggregates NVD, distro and GitHub advisories under their respective terms).
- EPSS: FIRST.org (free to use with attribution).
- CISA KEV: U.S. public domain.
