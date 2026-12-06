"""Build and verify the linked product table and coverage audit."""

import argparse
import csv
import io
import json
from collections import Counter, defaultdict

from build_final import (
    COLUMNS,
    CSV_PATH,
    EXPECTED_ROWS,
    METADATA_PATH,
    PROCESSED_DIR,
    load_sources,
)
from merge_datasets import fingerprint, read_json, save_bytes
from validate_pilot import read_list, require


PRODUCT_PATH = PROCESSED_DIR / "final_cve_products.csv"
AUDIT_PATH = PROCESSED_DIR / "final_coverage_audit.json"
PRODUCT_COLUMNS = ["cve_id", "vendor", "product", "product_source"]
ADVISORY_TAGS = {"Vendor Advisory", "Third Party Advisory"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()

    metadata, _ = read_json(METADATA_PATH)
    primary_bytes = CSV_PATH.read_bytes()
    primary_hash = fingerprint(primary_bytes)
    require(primary_hash == metadata["csv_sha256"], "Final CSV hash mismatch.")

    reader = csv.DictReader(io.StringIO(primary_bytes.decode("utf-8"), newline=""))
    require(reader.fieldnames == COLUMNS, "Final CSV header differs from the schema.")
    rows = list(reader)
    parent_ids = [row["cve_id"] for row in rows]
    require(len(parent_ids) == len(set(parent_ids)) == EXPECTED_ROWS, "Invalid parent IDs.")
    require(parent_ids == metadata["sampling"]["selected_ids"], "Parent IDs differ from the sample.")

    records, _, kev_by_id, provenance = load_sources()
    require(
        provenance["input_sha256"] == metadata["input_sha256"],
        "Saved sources differ from the final build metadata.",
    )

    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(PRODUCT_COLUMNS)
    product_row_count = 0
    totals = Counter()
    groups = defaultdict(Counter)

    for row in rows:
        cve_id = row["cve_id"]
        cve = records[cve_id]
        kev_listed = cve_id in kev_by_id
        status = cve.get("vulnStatus") or ""
        require(row["known_exploited"] == str(kev_listed), f"KEV mismatch: {cve_id}")
        require(row["nvd_status"] == status, f"NVD status mismatch: {cve_id}")

        vendors = read_list(row["vendor"], "vendor")
        products = read_list(row["product"], "product")
        require(len(vendors) == len(products), f"Unaligned product data: {cve_id}")
        pairs = list(zip(vendors, products))
        require(len(set(pairs)) == len(pairs), f"Duplicate pair: {cve_id}")
        require((None, None) not in pairs, f"Empty pair: {cve_id}")

        for vendor, product in pairs:
            writer.writerow((cve_id, vendor, product, "nvd_cpe"))
        product_row_count += len(pairs)

        tags = {
            tag
            for reference in cve.get("references", [])
            for tag in reference.get("tags", [])
        }
        counts = {
            "cves": 1,
            "cves_with_product_pair": int(bool(pairs)),
            "cves_without_product_pair": int(not pairs),
            "cves_with_any_reference_tag": int(bool(tags)),
            "cves_with_patch_tag": int("Patch" in tags),
            "cves_with_advisory_tag": int(bool(tags & ADVISORY_TAGS)),
            "cves_with_mitigation_tag": int("Mitigation" in tags),
        }
        totals.update(counts)
        groups[(status, kev_listed)].update(counts)

    require(sum(group["cves"] for group in groups.values()) == EXPECTED_ROWS, "Group count mismatch.")
    product_bytes = output.getvalue().encode("utf-8")
    audit = {
        "primary_csv_sha256": primary_hash,
        "product_csv_sha256": fingerprint(product_bytes),
        "product_rows": product_row_count,
        "totals": dict(totals),
        "by_nvd_status_and_kev": [
            {
                "nvd_status": status,
                "kev_listed": kev_listed,
                **counts,
            }
            for (status, kev_listed), counts in sorted(groups.items())
        ],
    }
    audit_bytes = (json.dumps(audit, indent=2) + "\n").encode("utf-8")

    if args.verify:
        require(PRODUCT_PATH.read_bytes() == product_bytes, "Saved product CSV differs from the rebuild.")
        require(AUDIT_PATH.read_bytes() == audit_bytes, "Saved coverage audit differs from the rebuild.")
        print("PRODUCT AND COVERAGE VERIFICATION PASSED")
    else:
        save_bytes(PRODUCT_PATH, product_bytes)
        save_bytes(AUDIT_PATH, audit_bytes)
        print("PRODUCT AND COVERAGE BUILD COMPLETE")

    print(f"Product rows: {product_row_count}")
    print(f"CVEs with a product pair: {totals['cves_with_product_pair']}")
    print(f"CVEs without a product pair: {totals['cves_without_product_pair']}")
    print(f"CVEs with any reference tag: {totals['cves_with_any_reference_tag']}")
    print(f"CVEs with a patch tag: {totals['cves_with_patch_tag']}")
    print(f"CVEs with an advisory tag: {totals['cves_with_advisory_tag']}")
    print(f"CVEs with a mitigation tag: {totals['cves_with_mitigation_tag']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise SystemExit(f"ERROR: {error}") from error
