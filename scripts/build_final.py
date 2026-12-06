"""Build or verify the final CVE dataset from the frozen source files."""

import argparse
import csv
import io
import json
import platform
import random
import re

from merge_datasets import (
    COLUMNS as PILOT_COLUMNS,
    RAW_DIR,
    ROOT,
    choose_cvss,
    date_text,
    fingerprint,
    product_cells,
    read_json,
    save_bytes,
    utc_time,
    weakness_cells,
)
from validate_pilot import check_date, check_score, read_list, require


PROCESSED_DIR = ROOT / "data" / "processed"
CSV_PATH = PROCESSED_DIR / "final_dataset.csv"
METADATA_PATH = PROCESSED_DIR / "final_build_metadata.json"
COLUMNS = PILOT_COLUMNS + [
    "nvd_status", "cvss_version", "cvss_source", "cvss_source_type",
]

YEAR = 2025
SEED = 602
EXPECTED_ROWS = 5000
EXPECTED_KEV = 197
EXPECTED_OUTSIDE_KEV = EXPECTED_ROWS - EXPECTED_KEV


def load_sources():
    nvd_meta, nvd_meta_bytes = read_json(RAW_DIR / "nvd_pilot_metadata.json")
    cisa_meta, cisa_meta_bytes = read_json(RAW_DIR / "cisa_kev_metadata.json")
    cisa, cisa_bytes = read_json(RAW_DIR / "cisa_kev.json")

    cisa_hash = fingerprint(cisa_bytes)
    require(
        cisa_hash == cisa_meta["raw_sha256"] == nvd_meta["cisa_raw_sha256"],
        "CISA catalog hash differs from the recorded snapshot.",
    )
    require(
        cisa["catalogVersion"] == cisa_meta["catalog_version"] == "2026.10.23",
        "Unexpected CISA catalog version.",
    )
    kev_by_id = {entry["cveID"]: entry for entry in cisa["vulnerabilities"]}
    require(
        len(kev_by_id) == len(cisa["vulnerabilities"]) == cisa["count"],
        "CISA catalog has duplicate IDs or an incorrect count.",
    )

    input_hashes = {
        "data/raw/nvd_pilot_metadata.json": fingerprint(nvd_meta_bytes),
        "data/raw/cisa_kev_metadata.json": fingerprint(cisa_meta_bytes),
        "data/raw/cisa_kev.json": cisa_hash,
    }
    records = {}
    retrieval_times = {}
    pages = nvd_meta["raw_pages"]
    require(len(pages) == 28, "Expected 28 saved NVD pages.")

    for page in pages:
        name = page["path"]
        response, response_bytes = read_json(ROOT / name)
        input_hashes[name] = fingerprint(response_bytes)
        require(input_hashes[name] == page["sha256"], f"Page hash mismatch: {name}")
        retrieved_at = utc_time(page["retrieved_at"]).strftime("%Y-%m-%d %H:%M:%S")

        for entry in response["vulnerabilities"]:
            cve = entry["cve"]
            cve_id = cve["id"]
            require(
                bool(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve_id)),
                f"Invalid CVE ID: {cve_id}",
            )
            require(cve_id not in records, f"Duplicate CVE in source pages: {cve_id}")
            require(utc_time(cve["published"]).year == YEAR, f"Outside frame: {cve_id}")
            records[cve_id] = cve
            retrieval_times[cve_id] = retrieved_at

    require(len(records) == 49972, "Expected 49,972 CVEs in the frozen frame.")
    provenance = {
        "input_sha256": input_hashes,
        "nvd_pages": pages,
        "cisa_catalog_version": cisa["catalogVersion"],
        "cisa_retrieved_at": cisa_meta["retrieved_at"],
    }
    return records, retrieval_times, kev_by_id, provenance


def select_ids(records, kev_by_id):
    eligible = {
        cve_id for cve_id, cve in records.items()
        if (cve.get("vulnStatus") or "").lower() not in {"reject", "rejected"}
    }
    kev_ids = eligible & kev_by_id.keys()
    outside_kev_ids = sorted(eligible - kev_by_id.keys())
    rejected_count = len(records) - len(eligible)

    require(rejected_count == 1821, "Unexpected rejected count.")
    require(len(kev_ids) == EXPECTED_KEV, "Unexpected eligible KEV count.")
    require(len(outside_kev_ids) == 47954, "Unexpected eligible count outside KEV.")

    sampled_ids = random.Random(SEED).sample(outside_kev_ids, EXPECTED_OUTSIDE_KEV)
    selected_ids = sorted(kev_ids.union(sampled_ids))
    require(len(selected_ids) == EXPECTED_ROWS, "Expected 5,000 unique selected IDs.")

    sampling = {
        "publication_year_utc": YEAR,
        "seed": SEED,
        "python_version": platform.python_version(),
        "method": "All eligible KEV IDs plus a random sample of sorted IDs outside KEV.",
        "frame_count": len(records),
        "excluded_rejected_count": rejected_count,
        "eligible_kev_count": len(kev_ids),
        "eligible_outside_kev_count": len(outside_kev_ids),
        "selected_kev_count": len(kev_ids),
        "selected_outside_kev_count": len(sampled_ids),
        "selected_ids": selected_ids,
    }
    return selected_ids, sampling


def make_row(cve, kev, retrieved_at):
    cve_id = cve["id"]
    score, severity, assessment = choose_cvss(cve)
    check_score("" if score is None else str(score), severity or "", assessment)
    assessment = assessment or {}

    vendor, product = product_cells(cve)
    vendor_names = read_list(vendor or "", "vendor")
    product_names = read_list(product or "", "product")
    require(len(vendor_names) == len(product_names), f"Unaligned product data: {cve_id}")

    cwe_ids, _ = weakness_cells(cve)
    descriptions = sorted({
        item["value"] for item in cve.get("descriptions", [])
        if item.get("lang") == "en" and item.get("value")
    })
    published = date_text(cve["published"])
    modified = date_text(cve["lastModified"])
    require(check_date(modified) >= check_date(published), f"Invalid date order: {cve_id}")

    if kev is not None:
        check_date(kev["dateAdded"])
        require(bool(kev["requiredAction"].strip()), f"Blank CISA action: {cve_id}")

    return {
        "cve_id": cve_id,
        "description": "\n".join(descriptions),
        "published_date": published,
        "last_modified_date": modified,
        "cvss_score": score,
        "severity": severity,
        "cwe_id": cwe_ids,
        "vendor": vendor,
        "product": product,
        "known_exploited": kev is not None,
        "kev_date_added": kev["dateAdded"] if kev is not None else None,
        "remediation_action": kev["requiredAction"] if kev is not None else None,
        "source": "NVD; CISA KEV",
        "retrieved_at": retrieved_at,
        "nvd_status": cve.get("vulnStatus"),
        "cvss_version": assessment.get("version"),
        "cvss_source": assessment.get("source"),
        "cvss_source_type": assessment.get("type"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()

    records, retrieval_times, kev_by_id, provenance = load_sources()
    selected_ids, sampling = select_ids(records, kev_by_id)

    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()

    kev_count = 0
    for cve_id in selected_ids:
        try:
            row = make_row(records[cve_id], kev_by_id.get(cve_id), retrieval_times[cve_id])
            require(list(row) == COLUMNS, "Exported fields differ from the final schema.")
            writer.writerow(row)
            kev_count += row["known_exploited"]
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{cve_id}: {error}") from error

    require(kev_count == EXPECTED_KEV, "Exported KEV count differs from the design.")
    csv_bytes = output.getvalue().encode("utf-8")

    metadata = {
        "script": "scripts/build_final.py",
        "row_count": len(selected_ids),
        "columns": COLUMNS,
        "kev_match_count": kev_count,
        "csv_sha256": fingerprint(csv_bytes),
        "sampling": sampling,
        **provenance,
    }
    metadata_bytes = (json.dumps(metadata, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    if args.verify:
        require(CSV_PATH.read_bytes() == csv_bytes, "Saved CSV differs from the rebuild.")
        require(
            METADATA_PATH.read_bytes() == metadata_bytes,
            "Saved metadata differs from the rebuild.",
        )
        print("FINAL VERIFICATION PASSED")
    else:
        save_bytes(CSV_PATH, csv_bytes)
        save_bytes(METADATA_PATH, metadata_bytes)
        print("FINAL BUILD COMPLETE")

    print(f"Rows: {len(selected_ids)}")
    print(f"Columns: {len(COLUMNS)}")
    print(f"KEV-listed: {kev_count}")
    print(f"Outside KEV: {len(selected_ids) - kev_count}")
    print(f"CSV SHA-256: {metadata['csv_sha256']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"ERROR: {error}") from error
