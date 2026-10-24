"""Merge the saved NVD pilot with the saved CISA KEV catalog."""

import csv
import hashlib
import io
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"
CSV_PATH = ROOT / "data" / "processed" / "pilot_dataset.csv"
METADATA_PATH = CSV_PATH.with_name("pilot_merge_metadata.json")

COLUMNS = [
    "cve_id", "description", "published_date", "last_modified_date",
    "cvss_score", "severity", "cwe_id", "vendor", "product",
    "known_exploited", "kev_date_added", "remediation_action",
    "source", "retrieved_at",
]

METRIC_ORDER = [
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV2", "2.0"),
]

"""Calculates the SHA-256 hash of a file's contents. This hash helps verify that the data has not been modified or corrupted since it was originally saved."""
def fingerprint(content):
    return hashlib.sha256(content).hexdigest()

"""Reads a JSON file and returns two things: the parsed Python data and the original file contents as bytes. The original bytes are used for hash verification."""
def read_json(path):
    content = path.read_bytes()
    return json.loads(content), content


def save_bytes(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(content)
    temporary.replace(path)


"""Converts a timestamp into a Python datetime object using UTC. If the timestamp does not specify a time zone, the function assumes UTC."""
def utc_time(value):
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


def date_text(value):
    return utc_time(value).date().isoformat() if value else None


"""Store several values as JSON text in one CSV cell."""
def list_cell(values):
    return json.dumps(values, ensure_ascii=False) if values else None


"""
Selects the preferred CVSS score and severity for a vulnerability. 
It prioritizes CVSS versions in the script's specified order, prefers NVD assessments, validates scores, and calculates severity when necessary.
"""
def choose_cvss(cve):
    for key, version in METRIC_ORDER:
        candidates = []

        for metric in cve.get("metrics", {}).get(key, []):
            data = metric.get("cvssData", {})
            score = data.get("baseScore")

            if score is None:
                continue

            if (
                type(score) not in (int, float)
                or not math.isfinite(score)
                or not 0 <= score <= 10
            ):
                raise ValueError(f"{cve['id']}: invalid CVSS score.")

            if data.get("version") != version:
                raise ValueError(f"{cve['id']}: unexpected CVSS version.")

            candidates.append(metric)

        if not candidates:
            continue

        def priority(metric):
            source = metric.get("source", "")
            return (
                source.lower() != "nvd@nist.gov",
                metric.get("type", "").lower() != "primary",
                source,
                metric["cvssData"].get("vectorString", ""),
                metric["cvssData"]["baseScore"],
            )

        metric = min(candidates, key=priority)
        data = metric["cvssData"]
        score = float(data["baseScore"])
        severity = data.get("baseSeverity") or metric.get("baseSeverity")
        derived = not bool(severity)

        if derived:
            if version == "2.0":
                severity = (
                    "HIGH" if score >= 7
                    else "MEDIUM" if score >= 4
                    else "LOW"
                )
            else:
                severity = (
                    "CRITICAL" if score >= 9
                    else "HIGH" if score >= 7
                    else "MEDIUM" if score >= 4
                    else "LOW" if score > 0
                    else "NONE"
                )

        if severity.upper() not in {
            "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"
        }:
            raise ValueError(f"{cve['id']}: invalid severity category.")

        details = {
            "version": version,
            "source": metric.get("source"),
            "type": metric.get("type"),
            "severity_derived_from_score": derived,
        }

        return score, severity.title(), details

    return None, None, None

"""
Reads a CPE identifier to extract the vendor and product names.
Splits fields at unescaped colons, keeping escaped colons inside names.
"""
def cpe_pair(criteria):
    parts = []
    current = []
    escaped = False

    for character in criteria:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            current.append(character)
            escaped = True
        elif character == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(character)

    parts.append("".join(current))

    if escaped or len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        raise ValueError(f"Unsupported or malformed CPE: {criteria}")

    def component(value):
        if value in {"", "*", "-"}:
            return None
        return re.sub(r"\\(.)", r"\1", value)

    return component(parts[3]), component(parts[4])

"""Recursively searches NVD's nested product configuration data and retrieves CPE identifiers marked as vulnerable."""
def vulnerable_cpes(node):
    if isinstance(node, list):
        for child in node:
            yield from vulnerable_cpes(child)

    elif isinstance(node, dict):
        for match in node.get("cpeMatch", []):
            if match.get("vulnerable") is True:
                yield match["criteria"]

        for key in ("nodes", "children"):
            yield from vulnerable_cpes(node.get(key, []))


"""
Uses vulnerable_cpes() and cpe_pair() to collect all unique affected vendor-product pairs. 
It sorts them and converts them into two corresponding JSON-formatted strings for the CSV."""
def product_cells(cve):
    pairs = {
        cpe_pair(criteria)
        for criteria in vulnerable_cpes(cve.get("configurations", []))
    }
    pairs.discard((None, None))
    pairs = sorted(pairs, key=lambda pair: (pair[0] or "", pair[1] or ""))

    return (
        list_cell([vendor for vendor, product in pairs]),
        list_cell([product for vendor, product in pairs]),
    )


"""
Extracts valid CWE identifiers associated with a vulnerability. 
It separates actual weakness identifiers, such as CWE-79, from placeholders like NVD-CWE-noinfo.
"""
def weakness_cells(cve):
    values = {
        item["value"]
        for weakness in cve.get("weaknesses", [])
        for item in weakness.get("description", [])
        if item.get("value")
    }

    actual_ids = sorted(
        value for value in values
        if re.fullmatch(r"CWE-[0-9]+", value)
    )
    placeholders = sorted(values - set(actual_ids))

    return list_cell(actual_ids), placeholders


"""Checks the original downloaded NVD API pages to verify that the selected CVE records have not changed. 
It also retrieves the original download timestamp for each CVE."""
def retrieval_times(pilot_by_id, nvd_metadata):
    times = {}

    for page in nvd_metadata["raw_pages"]:
        path = ROOT / page["path"]
        data, content = read_json(path)

        if fingerprint(content) != page["sha256"]:
            raise ValueError(
                f"Raw API page fingerprint mismatch: {path.name}"
            )

        for item in data["vulnerabilities"]:
            cve_id = item["cve"]["id"]

            if cve_id not in pilot_by_id:
                continue
            if cve_id in times:
                raise ValueError(
                    f"Repeated selected CVE in API pages: {cve_id}"
                )
            if item != pilot_by_id[cve_id]:
                raise ValueError(
                    f"Pilot record differs from its API page: {cve_id}"
                )

            times[cve_id] = utc_time(page["retrieved_at"]).strftime(
                "%Y-%m-%d %H:%M:%S"
            )

    if set(times) != set(pilot_by_id):
        raise ValueError(
            "Some pilot CVEs could not be matched to their raw API pages."
        )

    return times


def main():
    pilot, pilot_raw = read_json(RAW_DIR / "nvd_pilot.json")
    nvd_metadata, nvd_metadata_raw = read_json(
        RAW_DIR / "nvd_pilot_metadata.json"
    )
    cisa, cisa_raw = read_json(RAW_DIR / "cisa_kev.json")
    cisa_metadata, cisa_metadata_raw = read_json(
        RAW_DIR / "cisa_kev_metadata.json"
    )

    if fingerprint(pilot_raw) != nvd_metadata["pilot_sha256"]:
        raise ValueError("The NVD pilot does not match its metadata.")

    if fingerprint(cisa_raw) != nvd_metadata["cisa_raw_sha256"]:
        raise ValueError(
            "The CISA snapshot differs from the one used for sampling."
        )

    if fingerprint(cisa_raw) != cisa_metadata["raw_sha256"]:
        raise ValueError(
            "The CISA snapshot does not match its own metadata."
        )

    pilot_by_id = {
        item["cve"]["id"]: item
        for item in pilot["vulnerabilities"]
    }
    kev_by_id = {
        item["cveID"]: item
        for item in cisa["vulnerabilities"]
    }

    if len(pilot_by_id) != len(pilot["vulnerabilities"]):
        raise ValueError("The NVD pilot contains duplicate CVE IDs.")

    if len(pilot_by_id) != nvd_metadata["record_count"]:
        raise ValueError(
            "The NVD pilot count does not match its metadata."
        )

    if (
        len(kev_by_id) != len(cisa["vulnerabilities"])
        or len(kev_by_id) != cisa["count"]
    ):
        raise ValueError(
            "The CISA catalog has duplicate IDs or an incorrect count."
        )

    times = retrieval_times(pilot_by_id, nvd_metadata)
    rows = []
    choices = {}

    for cve_id in sorted(pilot_by_id):
        cve = pilot_by_id[cve_id]["cve"]
        kev = kev_by_id.get(cve_id)

        score, severity, cvss_details = choose_cvss(cve)
        vendor, product = product_cells(cve)
        cwe_ids, placeholders = weakness_cells(cve)

        descriptions = sorted({
            item["value"]
            for item in cve.get("descriptions", [])
            if item.get("lang") == "en" and item.get("value")
        })

        rows.append({
            "cve_id": cve_id,
            "description": "\n".join(descriptions) or None,
            "published_date": date_text(cve.get("published")),
            "last_modified_date": date_text(cve.get("lastModified")),
            "cvss_score": score,
            "severity": severity,
            "cwe_id": cwe_ids,
            "vendor": vendor,
            "product": product,
            "known_exploited": kev is not None,
            "kev_date_added": (
                date_text(kev.get("dateAdded")) if kev else None
            ),
            "remediation_action": (
                kev.get("requiredAction") if kev else None
            ),
            "source": "NVD; CISA KEV",
            "retrieved_at": times[cve_id],
        })

        choices[cve_id] = {
            "selected_cvss": cvss_details,
            "excluded_weakness_placeholders": placeholders,
        }

    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output, fieldnames=COLUMNS, lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(rows)
    csv_raw = output.getvalue().encode("utf-8")

    metadata = {
        "script": "scripts/merge_datasets.py",
        "merge_version": "1",
        "merged_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(rows),
        "kev_match_count": sum(
            row["known_exploited"] for row in rows
        ),
        "columns": COLUMNS,
        "input_sha256": {
            "nvd_pilot.json": fingerprint(pilot_raw),
            "nvd_pilot_metadata.json": fingerprint(nvd_metadata_raw),
            "cisa_kev.json": fingerprint(cisa_raw),
            "cisa_kev_metadata.json": fingerprint(cisa_metadata_raw),
        },
        "csv_sha256": fingerprint(csv_raw),
        "cisa_catalog_version": cisa["catalogVersion"],
        "cisa_retrieved_at": cisa_metadata["retrieved_at"],
        "rules": {
            "join": "Keep every NVD pilot CVE; match CISA by exact CVE ID.",
            "cvss_version_priority": [
                version for key, version in METRIC_ORDER
            ],
            "cvss_assessor_priority": (
                "NVD, then Primary, then source/vector/score order."
            ),
            "missing_values": (
                "Empty CSV cells; null for missing components inside JSON lists."
            ),
            "multi_value_fields": (
                "cwe_id, vendor and product contain JSON lists."
            ),
            "vendor_product": (
                "Aligned lists from sorted unique vulnerable CPE pairs."
            ),
            "source": (
                "Both sources contribute, including checking negative KEV membership."
            ),
            "retrieved_at": (
                "Original NVD page retrieval time, formatted in UTC."
            ),
            "cwe": (
                "NVD CWE identifiers only; placeholders recorded separately."
            ),
        },
        "limitations": [
            "The pilot deliberately includes 50 KEV matches; it is not a prevalence estimate.",
            "CVSS versions are mixed when v3 data is unavailable; consult per-CVE choices.",
            "Flattened CPE pairs do not preserve version ranges or AND/OR/negation logic.",
            "KEV absence refers only to the saved catalog snapshot.",
        ],
        "record_choices": choices,
    }

    save_bytes(CSV_PATH, csv_raw)
    metadata_text = json.dumps(
        metadata, indent=2, ensure_ascii=False
    ) + "\n"
    save_bytes(METADATA_PATH, metadata_text.encode("utf-8"))

    print(f"Saved {len(rows)} rows and {len(COLUMNS)} columns: {CSV_PATH}")
    print(f"KEV matches: {metadata['kev_match_count']}")
    print(f"Merge metadata: {METADATA_PATH}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Merge failed: {error}", file=sys.stderr)
        sys.exit(1)
