"""This is AI generated to Download and verify the private pilot dataset using a saved Hugging Face login."""

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path, PurePosixPath

import pandas as pd
from huggingface_hub import HfApi, hf_hub_download
from huggingface_hub.errors import HfHubHTTPError, LocalTokenNotFoundError

from validate_pilot import COLUMNS, EXPECTED_KEV, EXPECTED_ROWS


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_FILES = {
    "data/raw/cisa_kev.json",
    "data/raw/cisa_kev_metadata.json",
    "data/raw/nvd_pilot.json",
    "data/raw/nvd_pilot_metadata.json",
    "data/processed/pilot_dataset.csv",
    "data/processed/pilot_merge_metadata.json",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


# Accept only the dataset files and original API pages used by this project.
def read_manifest(content):
    manifest = json.loads(content)
    require(manifest.get("format") == "DATA602_HF_UPLOAD_V1",
            "The upload manifest has an unexpected format.")
    entries = manifest.get("files")
    require(isinstance(entries, list) and bool(entries),
            "The upload manifest has no file list.")

    names = set()
    for entry in entries:
        name = entry["path"]
        require(isinstance(name, str), "A manifest path is not text.")
        path = PurePosixPath(name)
        require(
            name == path.as_posix()
            and not path.is_absolute()
            and ".." not in path.parts
            and "\\" not in name
            and ":" not in name,
            f"Invalid manifest path: {name}",
        )
        is_page = (
            path.parts[:3] == ("data", "raw", "nvd_runs")
            and len(path.parts) == 5
            and path.suffix == ".json"
        )
        require(name in REQUIRED_FILES or is_page,
                f"Unexpected file in the manifest: {name}")
        require(name not in names, f"Duplicate manifest path: {name}")
        require(type(entry["size_bytes"]) is int and entry["size_bytes"] >= 0,
                f"Invalid file size in the manifest: {name}")
        require(isinstance(entry["sha256"], str)
                and bool(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])),
                f"Invalid SHA-256 in the manifest: {name}")
        names.add(name)

    require(REQUIRED_FILES <= names, "Required dataset files are missing from the manifest.")
    return entries


def check_contents(content, entry):
    require(len(content) == entry["size_bytes"],
            f"File size differs from the manifest: {entry['path']}")
    require(hashlib.sha256(content).hexdigest() == entry["sha256"],
            f"File hash differs from the manifest: {entry['path']}")


# Finish writing a temporary file before placing it at the final path.
def save_new_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".hf-download-", suffix=".tmp", delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(content)
        require(not path.exists(), f"A file appeared during download: {path}")
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def check_csv(path):
    # Preserve blank cells and the literal severity value "None".
    frame = pd.read_csv(path, keep_default_na=False)
    require(list(frame.columns) == COLUMNS, "The downloaded CSV has unexpected columns.")
    require(len(frame) == EXPECTED_ROWS, "The downloaded CSV must contain 400 records.")
    require(frame["cve_id"].is_unique, "The downloaded CSV contains duplicate CVE IDs.")
    matches = int(frame["known_exploited"].eq(True).sum())
    others = int(frame["known_exploited"].eq(False).sum())
    require(matches == EXPECTED_KEV and matches + others == EXPECTED_ROWS,
            "The downloaded CSV has unexpected KEV labels.")
    return frame.shape, matches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-id", default=os.environ.get("HF_REPO_ID"))
    parser.add_argument("--revision", default=os.environ.get("HF_REVISION") or "main")
    parser.add_argument("--output-dir", type=Path, default=ROOT,
                        help="Folder that will contain data/raw and data/processed.")
    args = parser.parse_args()
    require(bool(args.repo_id and args.repo_id.strip()),
            "Set HF_REPO_ID or provide --repo-id organization/dataset.")
    repo_id = args.repo_id.strip()
    output = args.output_dir.resolve()

    api = HfApi(token=True)
    info = api.dataset_info(repo_id=repo_id, revision=args.revision)
    require(info.private is True, "The dataset repository must be Private.")
    require(bool(info.sha), "The dataset repository has no commit to download.")

    # Pin every file to one commit, even when the requested revision is main.
    def fetch(name):
        return Path(hf_hub_download(
            repo_id=repo_id,
            repo_type="dataset",
            filename=name,
            revision=info.sha,
            token=True,
        )).read_bytes()

    entries = read_manifest(fetch("upload_manifest.json"))
    missing = []
    kept = 0

    # Check existing files first so a conflicting local snapshot is preserved.
    for entry in entries:
        target = (output / entry["path"]).resolve()
        require(target.is_relative_to(output / "data"),
                f"Download path is outside the output data folder: {entry['path']}")
        if target.exists():
            require(target.is_file(), f"Expected a file at: {target}")
            try:
                check_contents(target.read_bytes(), entry)
            except ValueError as error:
                raise ValueError(
                    f"Existing file differs: {target}. "
                    "Choose a different --output-dir to keep this local copy."
                ) from error
            kept += 1
        else:
            missing.append((entry, target))

    print(f"Repository: {repo_id}")
    print(f"Revision: {info.sha}")
    print(f"Output folder: {output}")
    print(f"Data files to restore: {len(missing)}")
    print(f"Matching local files retained: {kept}")

    for index, (entry, target) in enumerate(missing, start=1):
        print(f"[{index}/{len(missing)}] {entry['path']}")
        content = fetch(entry["path"])
        check_contents(content, entry)
        save_new_file(target, content)

    csv_path = output / "data/processed/pilot_dataset.csv"
    shape, matches = check_csv(csv_path)
    print("DOWNLOAD VERIFIED")
    print(f"Data files verified: {len(entries)}")
    print(f"Files restored: {len(missing)}")
    print(f"Matching files retained: {kept}")
    print(f"Pandas loaded CSV: {shape}")
    print(f"KEV matches: {matches}")
    print(f"CSV saved at: {csv_path}")


if __name__ == "__main__":
    try:
        main()
    except LocalTokenNotFoundError:
        print("ERROR: Log in with your own Hugging Face token first.",
              file=sys.stderr)
        sys.exit(1)
    except HfHubHTTPError as error:
        status = getattr(error.response, "status_code", None)
        print(f"Hugging Face request failed (HTTP {status}): {error}",
              file=sys.stderr)
        print("Check the repository ID, revision, login, and organization access.",
              file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
