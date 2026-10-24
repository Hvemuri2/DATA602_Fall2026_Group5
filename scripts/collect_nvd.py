import hashlib
import json
import os
import platform
import random
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import requests


ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"
API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

YEAR = 2025
SEED = 602
NON_KEV_COUNT = 350
KEV_COUNT = 50

PAGE_SIZE = 2000
PAUSE = 7
MAX_ATTEMPTS = 3
TIMEOUT = (10, 90)
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}

"""
avoid exposing a partially written destination file if the process is interrupted or fails
"""
def save_bytes(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(content)
    temporary.replace(path)


def json_bytes(data):
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    return text.encode("utf-8")

""" 
This function checks the structure and content of a page of NVD data to ensure it meets expected criteria. 
It raises ValueError if any checks fail, indicating that the data is not in the expected format or contains unexpected values.
"""
def check_page(data, start_index):
    if not isinstance(data, dict):
        raise ValueError("NVD response is not a JSON object.")

    for field in ("startIndex", "resultsPerPage", "totalResults"):
        if type(data.get(field)) is not int or data[field] < 0:
            raise ValueError(f"Invalid NVD pagination field: {field}")

    rows = data.get("vulnerabilities")
    if not isinstance(rows, list):
        raise ValueError("NVD response has no vulnerabilities list.")
    if data["startIndex"] != start_index:
        raise ValueError("NVD returned an unexpected page offset.")
    if data["resultsPerPage"] != len(rows):
        raise ValueError("NVD page size does not match its records.")
    if not rows and start_index < data["totalResults"]:
        raise ValueError("NVD returned an empty page before the end.")

    for row in rows:
        cve = row.get("cve") if isinstance(row, dict) else None
        if not isinstance(cve, dict):
            raise ValueError("NVD record has no cve object.")

        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not re.fullmatch(
            r"CVE-[0-9]{4}-[0-9]{4,19}", cve_id
        ):
            raise ValueError("NVD record has an invalid CVE ID.")

        if not isinstance(cve.get("published"), str):
            raise ValueError(f"{cve_id} has no publication timestamp.")

"""
This function retrieves a page of data from the NVD API using the provided session and parameters.
It implements retry logic to handle errors and rate limiting, waiting between attempts as necessary.
If the request is successful, it returns the parsed JSON data, the raw response content, 
and details about the retrieval attempt. If all attempts fail, it raises a RuntimeError.
"""
def get_page(session, params):
    for attempt in range(1, MAX_ATTEMPTS + 1):
        time.sleep(PAUSE)
        retry_after = None

        try:
            with session.get(API_URL, params=params, timeout=TIMEOUT) as response:
                retry_after = response.headers.get("Retry-After")

                if (
                    response.status_code != 200
                    and response.status_code not in RETRY_STATUSES
                ):
                    raise RuntimeError(
                        f"NVD returned HTTP {response.status_code}. "
                        "Check the request parameters"
                    )

                response.raise_for_status()
                raw = response.content
                data = json.loads(raw)
                check_page(data, params["startIndex"])

                details = {
                    "retrieved_at": datetime.now(timezone.utc).isoformat(),
                    "nvd_timestamp": data.get("timestamp"),
                    "attempts": attempt,
                }
                return data, raw, details

        except (requests.RequestException, ValueError) as error:
            if attempt == MAX_ATTEMPTS:
                raise RuntimeError(
                    f"NVD request failed after {MAX_ATTEMPTS} attempts: {error}"
                ) from error

            wait = 30 * 2 ** (attempt - 1)

            if retry_after:
                try:
                    wait = max(wait, float(retry_after))
                except ValueError:
                    try:
                        retry_date = parsedate_to_datetime(retry_after)
                        wait = max(
                            wait,
                            (retry_date - datetime.now(timezone.utc)).total_seconds(),
                        )
                    except (TypeError, ValueError, OverflowError):
                        pass

            print(f"Attempt {attempt} failed: {error}")
            print(f"Waiting {wait:.0f} seconds before retrying.")
            time.sleep(wait)

""" 
This function collects all CVE records from the NVD API for a specified year, broken down by quarter.
It iterates through each quarter, making paginated requests to the API and storing the results in a dictionary. 
It also logs details about each request, including parameters, file paths, and checksums.
Returns a tuple containing the collected records and the request log.
"""
def collect_year(session, run_dir):
    records = {}
    request_log = []

    for month in (1, 4, 7, 10):
        start = datetime(YEAR, month, 1, tzinfo=timezone.utc)

        if month == 10:
            next_start = datetime(YEAR + 1, 1, 1, tzinfo=timezone.utc)
        else:
            next_start = datetime(YEAR, month + 3, 1, tzinfo=timezone.utc)

        end = next_start - timedelta(milliseconds=1)
        index = 0
        expected_total = None

        while True:
            params = {
                "pubStartDate": start.isoformat(timespec="milliseconds"),
                "pubEndDate": end.isoformat(timespec="milliseconds"),
                "resultsPerPage": PAGE_SIZE,
                "startIndex": index,
            }

            quarter = (month + 2) // 3
            print(f"Fetching {YEAR}, quarter {quarter}, offset {index}")
            data, raw, details = get_page(session, params)

            if expected_total is None:
                expected_total = data["totalResults"]
            elif data["totalResults"] != expected_total:
                raise RuntimeError(
                    "NVD's result count changed during pagination. Retry later."
                )

            page_path = run_dir / f"month_{month:02d}_offset_{index:06d}.json"
            save_bytes(page_path, raw)

            request_log.append({
                **details,
                "params": params,
                "path": page_path.relative_to(ROOT).as_posix(),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "total_results": expected_total,
            })

            for row in data["vulnerabilities"]:
                cve = row["cve"]
                published = datetime.fromisoformat(cve["published"])
                if published.tzinfo is None:
                    published = published.replace(tzinfo=timezone.utc)

                if not start <= published <= end:
                    raise RuntimeError(
                        f"{cve['id']} falls outside the requested dates."
                    )

                if cve["id"] in records:
                    raise RuntimeError(
                        f"Repeated CVE during pagination: {cve['id']}"
                    )

                records[cve["id"]] = row

            print(
                f"Received {len(data['vulnerabilities'])} records; "
                f"window total {expected_total}"
            )

            index += data["resultsPerPage"]
            if index >= expected_total:
                break

    return records, request_log

""" 
Select 350 vulnerabilities not listed in the saved CISA catalog and 50 listed in it.
The CISA catalog identifies vulnerabilities known to have been exploited.
Leave out records marked as rejected.
Use a fixed random seed so the same input data produces the same selection.
Being absent from the catalog does not prove a vulnerability was never exploited.
"""
def select_ids(records, kev_ids):
    eligible = {
        cve_id
        for cve_id, row in records.items()
        if row["cve"].get("vulnStatus", "").lower() not in {"reject", "rejected"}
    }

    non_kev_pool = sorted(eligible - kev_ids)
    kev_pool = sorted(eligible & kev_ids)

    print(
        f"Eligible pools: {len(non_kev_pool)} non-KEV, "
        f"{len(kev_pool)} KEV"
    )

    if len(non_kev_pool) < NON_KEV_COUNT or len(kev_pool) < KEV_COUNT:
        raise RuntimeError(
            "The publication year does not contain enough records for both quotas. "
            "Keep the outputs and share these pool counts before changing the plan."
        )

    rng = random.Random(SEED)
    non_kev_sample = rng.sample(non_kev_pool, NON_KEV_COUNT)
    kev_sample = rng.sample(kev_pool, KEV_COUNT)

    return non_kev_sample, kev_sample, len(non_kev_pool), len(kev_pool)


def main():
    started = datetime.now(timezone.utc)

    cisa_path = RAW_DIR / "cisa_kev.json"
    cisa_raw = cisa_path.read_bytes()
    cisa = json.loads(cisa_raw)
    cisa_metadata = json.loads(
        (RAW_DIR / "cisa_kev_metadata.json").read_text(encoding="utf-8")
    )

    cisa_hash = hashlib.sha256(cisa_raw).hexdigest()
    if cisa_hash != cisa_metadata["raw_sha256"]:
        raise ValueError("The CISA snapshot does not match its metadata.")

    kev_ids = {row["cveID"] for row in cisa["vulnerabilities"]}
    if cisa["count"] != len(kev_ids):
        raise ValueError("The CISA count is invalid or its CVE IDs are duplicated.")

    run_dir = RAW_DIR / "nvd_runs" / started.strftime("%Y%m%dT%H%M%S%fZ")
    api_key = os.environ.get("NVD_API_KEY", "").strip() # were using public accss for now, but added this just in case for future.

    with requests.Session() as session:
        session.headers.update({
            "User-Agent": "DATA602_Group5",
            "Accept": "application/json",
        })

        if api_key:
            session.headers["apiKey"] = api_key

        records, request_log = collect_year(session, run_dir)

    non_kev, kev, non_pool_count, kev_pool_count = select_ids(records, kev_ids)
    selected_ids = sorted(non_kev + kev)

    pilot = {
        "format": "DATA602_NVD_PILOT_V1",
        "vulnerabilities": [records[cve_id] for cve_id in selected_ids],
    }
    pilot_raw = json_bytes(pilot)

    if hashlib.sha256(cisa_path.read_bytes()).hexdigest() != cisa_hash:
        raise RuntimeError(
            "The CISA snapshot changed while this collector was running."
        )

    metadata = {
        "collector": "scripts/collect_nvd.py",
        "collector_version": "1",
        "api_url": API_URL,
        "started_at": started.isoformat(),
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "requests_version": requests.__version__,
        "api_key_used": bool(api_key),
        "request_pause_seconds": PAUSE,
        "max_attempts": MAX_ATTEMPTS,
        "timeout_seconds": {"connect": TIMEOUT[0], "read": TIMEOUT[1]},
        "sampling": {
            "publication_year_utc": YEAR,
            "method": "random.sample of sorted eligible IDs; non-KEV drawn first",
            "seed": SEED,
            "frame_count": len(records),
            "eligible_non_kev_count": non_pool_count,
            "eligible_kev_count": kev_pool_count,
            "excluded_rejected_count": (
                len(records) - non_pool_count - kev_pool_count
            ),
            "selected_non_kev_ids": non_kev,
            "selected_kev_ids": kev,
            "limitations": (
                "Enriched integration pilot, not a prevalence estimate. "
                "Limited to NVD publication year 2025 and saved KEV membership; "
                "absence from KEV is not proof of no exploitation."
            ),
        },
        "cisa_catalog_version": cisa["catalogVersion"],
        "cisa_raw_sha256": cisa_hash,
        "cisa_retrieved_at": cisa_metadata["retrieved_at"],
        "record_count": len(selected_ids),
        "pilot_sha256": hashlib.sha256(pilot_raw).hexdigest(),
        "raw_pages": request_log,
    }

    save_bytes(RAW_DIR / "nvd_pilot.json", pilot_raw)
    save_bytes(RAW_DIR / "nvd_pilot_metadata.json", json_bytes(metadata))

    print(
        f"Saved pilot: {len(selected_ids)} unique CVEs "
        f"({len(non_kev)} non-KEV, {len(kev)} KEV)"
    )
    print(f"Pilot and metadata: {RAW_DIR}")
    print(f"Unchanged API pages: {run_dir}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        print(f"Collection failed: {error}", file=sys.stderr)
        sys.exit(1)