#!/usr/bin/env python3
"""Export one collection day from Porygon into flat files.

Writes datasets/vuln-daily/<date>/:
  raw/<scan_id>.trivy.json   the untouched Trivy report Porygon stored
  raw/<scan_id>.sbom.json    the untouched CycloneDX SBOM Porygon stored
  raw/<scan_id>.scan.json    Porygon's scan record (scanner metadata, intel provenance)
  images.csv                 one row per panel image, including failures
  findings.csv               one row per vulnerability entry in the raw Trivy report
  intel.csv                  EPSS / CISA KEV values for every CVE seen that day
  manifest.json              provenance, tool versions, database dates, file checksums

Values are copied, never computed or filled: an absent value stays empty.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    CVE_PATTERN,
    DEFAULT_BASE_URL,
    _cvss,
    day_dir,
    psql,
    scan_record,
    stored_document,
    parse_date,
    read_json,
    run,
    sha256_file,
    utc_now,
    write_json,
)

IMAGE_FIELDS = [
    "date", "day_number", "image_key", "panel", "status", "error", "attempts", "pull_result", "platform", "os", "architecture",
    "image_digest", "image_id", "image_created", "os_family", "os_name", "os_eosl",
    "scan_id", "scan_reference", "scan_completed_at", "trivy_report_created_at",
    "vulnerability_entries", "cve_entries", "non_cve_entries", "distinct_cves", "packages_listed",
    "epss_fetch_complete", "kev_fetch_complete", "kev_catalog_version",
]
FINDING_FIELDS = [
    "date", "image_key", "panel", "image_digest", "scan_id", "vulnerability_id", "id_type",
    "target", "class", "package_type", "package_name", "package_id", "package_path",
    "installed_version", "fixed_version", "status", "severity", "severity_source",
    "cvss_score", "cvss_vector", "cvss_source", "published_date", "last_modified_date",
    "cwe_ids", "data_source_id", "title", "primary_url",
]
INTEL_FIELDS = [
    "date", "cve_id", "epss_score", "epss_percentile", "epss_date", "kev", "kev_date_added",
    "kev_due_date", "kev_vendor_project", "kev_product", "kev_known_ransomware_use",
    "epss_record_returned", "coverage", "fetched_at",
]


def id_type(vuln_id: str) -> str:
    if CVE_PATTERN.match(vuln_id):
        return "CVE"
    return vuln_id.split("-", 1)[0] if "-" in vuln_id else "OTHER"


def blank(value):
    return "" if value is None else value


def finding_rows(report: dict, base: dict) -> list[dict]:
    rows = []
    for result in report.get("Results") or []:
        for item in result.get("Vulnerabilities") or []:
            vuln_id = str(item.get("VulnerabilityID") or "").upper()
            score, vector, source = _cvss(item)
            rows.append(base | {
                "vulnerability_id": vuln_id,
                "id_type": id_type(vuln_id),
                "target": result.get("Target"),
                "class": result.get("Class"),
                "package_type": result.get("Type"),
                "package_name": item.get("PkgName"),
                "package_id": item.get("PkgID"),
                "package_path": item.get("PkgPath"),
                "installed_version": item.get("InstalledVersion"),
                "fixed_version": item.get("FixedVersion"),
                "status": item.get("Status"),
                "severity": item.get("Severity"),
                "severity_source": item.get("SeveritySource"),
                "cvss_score": score,
                "cvss_vector": vector,
                "cvss_source": source,
                "published_date": item.get("PublishedDate"),
                "last_modified_date": item.get("LastModifiedDate"),
                "cwe_ids": ";".join(item.get("CweIDs") or []),
                "data_source_id": (item.get("DataSource") or {}).get("ID"),
                "title": item.get("Title"),
                "primary_url": item.get("PrimaryURL"),
            })
    return rows


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="raise")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: blank(row.get(key)) for key in fields})


def trivy_db_metadata() -> dict:
    out = {}
    for name, path in (("db", "/var/lib/trivy/db/metadata.json"), ("java_db", "/var/lib/trivy/java-db/metadata.json")):
        result = run(["docker", "compose", "exec", "-T", "scanner", "cat", path], timeout=60)
        if result.returncode == 0:
            try:
                out[name] = json.loads(result.stdout)
            except json.JSONDecodeError:
                out[name] = {"unparsed": result.stdout[:500]}
        else:
            out[name] = {"unavailable": result.stderr.strip()[:300]}
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--date", help="collection date YYYY-MM-DD (default: today)")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    on = parse_date(args.date)
    day = on.isoformat()
    out = day_dir(on)
    status = read_json(out / "status.json")
    if not status:
        raise SystemExit(f"No status.json for {day}; run daily_scan.py first")
    raw_dir = out / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    image_rows, all_findings, intel_by_cve, ok_scan_ids = [], [], {}, []
    for tag, rec in sorted(status["images"].items(), key=lambda kv: (kv[1].get("panel") != "fixed", kv[0])):
        row = {
            "date": day, "day_number": status["day_number"], "image_key": tag, "panel": rec.get("panel"),
            "status": rec.get("status"), "error": rec.get("error"), "attempts": rec.get("attempts"), "pull_result": rec.get("pull_result"),
            "platform": rec.get("platform_requested"), "os": rec.get("os"), "architecture": rec.get("architecture"),
            "image_digest": rec.get("image_digest"), "image_id": rec.get("image_id"),
            "image_created": rec.get("image_created"), "scan_id": rec.get("scan_id"),
        }
        if rec.get("status") == "ok":
            scan_id = rec["scan_id"]
            scan = scan_record(base, scan_id, rec["image_digest"])
            report = stored_document("vulnerability_report_artifacts", scan_id)
            write_json(raw_dir / f"{scan_id}.trivy.json", report)
            write_json(raw_dir / f"{scan_id}.sbom.json", stored_document("sbom_artifacts", scan_id))
            write_json(raw_dir / f"{scan_id}.scan.json", scan)

            meta = (report.get("Metadata") or {}).get("OS") or {}
            intel_meta = (scan.get("scanner_metadata") or {}).get("intelligence") or {}
            findings = finding_rows(report, {"date": day, "image_key": tag, "panel": rec["panel"],
                                             "image_digest": rec["image_digest"], "scan_id": scan_id})
            all_findings.extend(findings)
            row |= {
                "os_family": meta.get("Family"), "os_name": meta.get("Name"), "os_eosl": bool(meta.get("EOSL")),
                "scan_reference": scan["scan_reference"],
                "scan_completed_at": scan["completed_at"],
                "trivy_report_created_at": report.get("CreatedAt"),
                "vulnerability_entries": len(findings),
                "cve_entries": sum(1 for f in findings if f["id_type"] == "CVE"),
                "non_cve_entries": sum(1 for f in findings if f["id_type"] != "CVE"),
                "distinct_cves": len({f["vulnerability_id"] for f in findings if f["id_type"] == "CVE"}),
                "packages_listed": sum(len(r.get("Packages") or []) for r in report.get("Results") or []),
                "epss_fetch_complete": intel_meta.get("epss_fetch_complete"),
                "kev_fetch_complete": intel_meta.get("kev_fetch_complete"),
                "kev_catalog_version": (intel_meta.get("kev_catalog") or {}).get("catalog_version"),
            }
            ok_scan_ids.append(scan_id)
        image_rows.append(row)

    # EPSS / KEV values exactly as Porygon stored them for every CVE in today's scans.
    # Porygon keeps only the latest value per CVE, so this must run on the collection day.
    if ok_scan_ids:
        ids = ",".join(f"'{s}'" for s in ok_scan_ids if all(c in "0123456789abcdef-" for c in s))
        text = psql(
            "copy (select cve_id, epss_score, epss_percentile, epss_date, kev, kev_date_added, kev_due_date,"
            " kev_vendor_project, kev_product, kev_known_ransomware_use,"
            " source_metadata->>'epss_record_returned' as epss_record_returned,"
            " source_metadata->>'coverage' as coverage, fetched_at"
            " from vulnerability_intel where cve_id in"
            f" (select distinct cve_id from vulnerability_findings where scan_id in ({ids}))"
            " order by cve_id) to stdout with csv header"
        )
        for intel in csv.DictReader(io.StringIO(text)):
            intel["kev"] = {"t": "True", "f": "False"}.get(intel["kev"], intel["kev"])
            intel_by_cve[intel["cve_id"]] = {"date": day, **intel}

    write_csv(out / "images.csv", IMAGE_FIELDS, image_rows)
    write_csv(out / "findings.csv", FINDING_FIELDS, all_findings)
    write_csv(out / "intel.csv", INTEL_FIELDS, [intel_by_cve[k] for k in sorted(intel_by_cve)])

    version = run(["docker", "compose", "exec", "-T", "scanner", "trivy", "--version"], timeout=60)
    files = sorted(p for p in out.rglob("*") if p.is_file() and p.name != "manifest.json")
    manifest = {
        "dataset": "porygon-vuln-daily",
        "date": day,
        "day_number": status["day_number"],
        "exported_at": utc_now(),
        "collector": "Porygon scanner service (Trivy) via scripts/dataset/daily_scan.py",
        "platform": "linux/amd64",
        "trivy_version_output": version.stdout.strip() if version.returncode == 0 else None,
        "trivy_databases": trivy_db_metadata(),
        "images_total": len(image_rows),
        "images_ok": sum(1 for r in image_rows if r["status"] == "ok"),
        "finding_rows": len(all_findings),
        "intel_rows": len(intel_by_cve),
        "files": {str(p.relative_to(out)): sha256_file(p) for p in files},
    }
    write_json(out / "manifest.json", manifest)
    print(f"Exported {day}: {manifest['images_ok']}/{manifest['images_total']} images ok, "
          f"{len(all_findings)} finding rows, {len(intel_by_cve)} CVEs with intel -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
