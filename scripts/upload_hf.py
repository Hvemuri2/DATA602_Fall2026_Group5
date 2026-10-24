"""Generated using AI to upload the pilot dataset and source snapshots to a private Hugging Face dataset repository."""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path, PurePosixPath

from huggingface_hub import CommitOperationAdd, HfApi
from huggingface_hub.errors import HfHubHTTPError, LocalTokenNotFoundError

from validate_pilot import validate


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = "upload_manifest.json"
BASE_FILES = [
    "data/raw/cisa_kev.json",
    "data/raw/cisa_kev_metadata.json",
    "data/raw/nvd_pilot.json",
    "data/raw/nvd_pilot_metadata.json",
    "data/processed/pilot_dataset.csv",
    "data/processed/pilot_merge_metadata.json",
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def git_blob_id(content):
    header = f"blob {len(content)}\0".encode("ascii")
    return hashlib.sha1(header + content).hexdigest()


# Use the exact API pages recorded by the collector, not every local raw file.
def build_bundle():
    validate()

    metadata = json.loads(
        (ROOT / "data/raw/nvd_pilot_metadata.json").read_bytes()
    )
    names = list(BASE_FILES)
    for page in metadata["raw_pages"]:
        name = page["path"]
        path = PurePosixPath(name)
        require(
            not path.is_absolute()
            and ".." not in path.parts
            and path.parts[:3] == ("data", "raw", "nvd_runs")
            and path.suffix == ".json",
            f"Unexpected API page path: {name}",
        )
        names.append(name)

    require(len(names) == len(set(names)), "Upload list contains duplicate paths.")

    # Keep the bytes in memory so files cannot change during the upload.
    payloads = {}
    data_root = (ROOT / "data").resolve()
    for name in sorted(names):
        path = (ROOT / name).resolve()
        require(path.is_relative_to(data_root), f"File is outside data/: {name}")
        payloads[name] = path.read_bytes()

    merge = json.loads(payloads["data/processed/pilot_merge_metadata.json"])
    nvd = json.loads(payloads["data/raw/nvd_pilot_metadata.json"])
    expected = {
        f"data/raw/{name}": value
        for name, value in merge["input_sha256"].items()
    }
    expected["data/processed/pilot_dataset.csv"] = merge["csv_sha256"]
    expected.update({page["path"]: page["sha256"] for page in nvd["raw_pages"]})

    for name, expected_hash in expected.items():
        require(sha256(payloads[name]) == expected_hash,
                f"File changed or its hash is incorrect: {name}")

    manifest = {
        "format": "DATA602_HF_UPLOAD_V1",
        "files": [
            {
                "path": name,
                "size_bytes": len(content),
                "sha256": sha256(content),
            }
            for name, content in payloads.items()
        ],
    }
    payloads[MANIFEST_PATH] = (
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    return payloads


def check_repository(api, repo_id):
    info = api.dataset_info(repo_id=repo_id, revision="main")
    require(info.private is True, "The destination dataset must be Private.")
    api.auth_check(repo_id=repo_id, repo_type="dataset", write=True)
    return info


# Compare the uploaded files with the frozen local bytes at one exact commit.
def verify_files(api, repo_id, revision, payloads):
    info = api.dataset_info(repo_id=repo_id, revision=revision)
    require(info.private is True, "The dataset is no longer Private.")

    remote = api.get_paths_info(
        repo_id=repo_id,
        repo_type="dataset",
        revision=revision,
        paths=list(payloads),
    )
    by_path = {item.path: item for item in remote}
    require(set(by_path) == set(payloads), "Some expected remote files are missing.")

    for name, content in payloads.items():
        item = by_path[name]
        require(item.size == len(content), f"Remote file size differs: {name}")

        # Large files report SHA-256; ordinary Git files report a Git blob ID.
        if item.lfs is not None:
            matches = item.lfs.sha256 == sha256(content)
        else:
            matches = item.blob_id == git_blob_id(content)
        require(matches, f"Remote file contents differ: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-id", default=os.environ.get("HF_REPO_ID"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true",
                      help="Validate and show the upload plan without uploading.")
    mode.add_argument("--verify-only", action="store_true",
                      help="Check existing remote files without uploading.")
    args = parser.parse_args()
    require(bool(args.repo_id and args.repo_id.strip()),
            "Set HF_REPO_ID or provide --repo-id organization/dataset.")
    repo_id = args.repo_id.strip()

    payloads = build_bundle()
    api = HfApi(token=True)
    info = check_repository(api, repo_id)

    print(f"Repository: {repo_id}")
    print("Private: True")
    print(f"Files in bundle: {len(payloads)}")
    print(f"Total size: {sum(map(len, payloads.values())) / 1024**2:.2f} MiB")

    if args.dry_run:
        for name, content in payloads.items():
            print(f"  {name} ({len(content):,} bytes)")
        print("DRY RUN PASSED. No files uploaded.")
        return

    if args.verify_only:
        require(bool(info.sha), "The repository has no commit to verify.")
        verify_files(api, repo_id, info.sha, payloads)
        print(f"VERIFICATION PASSED: {len(payloads)} files at {info.sha}")
        return

    operations = [
        CommitOperationAdd(path_in_repo=name, path_or_fileobj=content)
        for name, content in payloads.items()
    ]
    print("Uploading the validated bundle...")
    commit = api.create_commit(
        repo_id=repo_id,
        repo_type="dataset",
        revision="main",
        parent_commit=info.sha or None,
        operations=operations,
        commit_message="Upload validated pilot dataset and source snapshots",
    )
    print(f"Commit: {commit.oid}")
    print(f"Commit URL: {commit.commit_url}")
    print("Checking uploaded file sizes and hashes...")
    verify_files(api, repo_id, commit.oid, payloads)
    print(f"UPLOAD VERIFIED: {len(payloads)} files at {commit.oid}")


if __name__ == "__main__":
    try:
        main()
    except LocalTokenNotFoundError:
        print("ERROR: Log in first with .\\.venv\\Scripts\\hf.exe auth login",
              file=sys.stderr)
        sys.exit(1)
    except HfHubHTTPError as error:
        status = getattr(error.response, "status_code", None)
        print(f"Hugging Face request failed (HTTP {status}): {error}",
              file=sys.stderr)
        if status in (401, 403):
            print("Check your login, token permissions, and organization role.",
                  file=sys.stderr)
        elif status == 404:
            print("Check the repository ID and access to the private dataset.",
                  file=sys.stderr)
        elif status == 409:
            print("The remote repository changed. Review it before retrying.",
                  file=sys.stderr)
        print("Check the dataset's commit history before retrying an interrupted upload.",
              file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        print("If an upload started, check its commit history before retrying.",
              file=sys.stderr)
        sys.exit(1)
