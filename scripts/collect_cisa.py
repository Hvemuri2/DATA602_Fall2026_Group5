import hashlib
import json
import platform
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import requests


PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = PROJECT_ROOT / "data" / "raw"
CATALOG_PATH = OUTPUT_DIR / "cisa_kev.json"
METADATA_PATH = OUTPUT_DIR / "cisa_kev_metadata.json"

SOURCE_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json",
)

TIMEOUT = (10, 60)  # Connection timeout and read timeout in seconds.
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")

REQUIRED_ENTRY_FIELDS = (
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
)

""" 
This is to ensure that the catalog is valid and meets the expected structure. 
It checks for required fields, correct data types, and proper formatting of dates and CVE identifiers. 
If any validation fails, it raises a ValueError. 
"""

def validate_catalog(catalog):

    if not isinstance(catalog, dict):
        raise ValueError("The catalog must be a JSON object.")

    for field in ("catalogVersion", "dateReleased"):
        if not isinstance(catalog.get(field), str) or not catalog[field].strip():
            raise ValueError(f"Missing or invalid catalog field: {field}")

    released = datetime.fromisoformat(catalog["dateReleased"])
    if released.tzinfo is None:
        raise ValueError("Catalog dateReleased must include a timezone.")

    entries = catalog.get("vulnerabilities")
    if not isinstance(entries, list) or not entries:
        raise ValueError("The vulnerabilities field must be a nonempty list.")

    count = catalog.get("count")
    if type(count) is not int or count != len(entries):
        raise ValueError("Catalog count does not match the number of entries.")

    seen_ids = set()

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Entry {index} is not a JSON object.")

        for field in REQUIRED_ENTRY_FIELDS:
            if not isinstance(entry.get(field), str):
                raise ValueError(f"Entry {index} has a missing/invalid {field}.")

        cve_id = entry["cveID"]
        if not CVE_PATTERN.fullmatch(cve_id):
            raise ValueError(f"Invalid CVE identifier: {cve_id!r}")
        if cve_id in seen_ids:
            raise ValueError(f"Duplicate CVE identifier: {cve_id}")
        seen_ids.add(cve_id)

        for field in ("dateAdded", "dueDate"):
            value = entry[field]
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
                raise ValueError(f"{cve_id}: invalid {field} format.")
            date.fromisoformat(value)

""" 
This function attempts to download the KEV catalog from the official CISA sources.
It tries each source URL in order, and if a source fails (due to network issues, invalid JSON, or failed validation), 
it records the failure and moves on to the next source. If all sources fail, 
it raises a RuntimeError. 
The function returns the raw bytes of the catalog, the parsed JSON catalog, and metadata about the download attempt.
"""
def download_catalog():
    failed_attempts = []

    with requests.Session() as session:
        session.headers.update(
            {
                "User-Agent": "DATA602_Group5",
                "Accept": "application/json",
            }
        )

        for url in SOURCE_URLS:
            print(f"Trying: {url}")

            try:
                with session.get(url, timeout=TIMEOUT) as response:
                    response.raise_for_status()
                    raw_bytes = response.content
                    catalog = json.loads(raw_bytes)
                    validate_catalog(catalog)

                    metadata = {
                        "requested_url": url,
                        "resolved_url": response.url,
                        "retrieved_at": datetime.now(timezone.utc).isoformat(),
                        "http_status": response.status_code,
                        "etag": response.headers.get("ETag"),
                        "last_modified": response.headers.get("Last-Modified"),
                        "failed_attempts": failed_attempts,
                    }

                return raw_bytes, catalog, metadata

            except (requests.RequestException, ValueError, UnicodeError) as exc:
                message = f"{type(exc).__name__}: {exc}"
                failed_attempts.append({"url": url, "error": message})
                print(f"Source failed: {message}", file=sys.stderr)

    raise RuntimeError(
        "Neither official source returned a valid KEV catalog. "
        "Check the messages above and your internet connection."
    )

""" 
This function writes content to a file atomically. 
It first writes the content to a temporary file, 
and then replaces the target file with the temporary file. 
This ensures that the target file is not left in a partially 
written state if an error occurs during the write operation. 
"""
def atomic_write(path, content):
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    temporary_path.write_bytes(content)
    temporary_path.replace(path)

""" This is just the main function """
def main():
    raw_bytes, catalog, metadata = download_catalog()

    metadata.update(
        {
            "collector": "scripts/collect_cisa.py",
            "collector_version": "1",
            "python_version": platform.python_version(),
            "requests_version": requests.__version__,
            "source_priority": list(SOURCE_URLS),
            "timeout_seconds": {
                "connect": TIMEOUT[0],
                "read": TIMEOUT[1],
            },
            "catalog_version": catalog["catalogVersion"],
            "catalog_date_released": catalog["dateReleased"],
            "record_count": len(catalog["vulnerabilities"]),
            "raw_filename": CATALOG_PATH.name,
            "raw_size_bytes": len(raw_bytes),
            "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }
    )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write(CATALOG_PATH, raw_bytes)
    atomic_write(
        METADATA_PATH,
        (json.dumps(metadata, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
    )

    print(f"Catalog version: {catalog['catalogVersion']}")
    print(f"Records: {len(catalog['vulnerabilities'])}")
    print(f"Saved catalog: {CATALOG_PATH}")
    print(f"Saved metadata: {METADATA_PATH}")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)