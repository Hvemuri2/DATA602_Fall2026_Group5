"""Upload or restore the final private Hugging Face dataset bundle."""

import argparse
import json
import re
from pathlib import Path

from huggingface_hub import CommitOperationAdd, HfApi, hf_hub_download

from download_hf import check_contents, save_new_file
from upload_hf import check_repository, sha256, verify_files


ROOT = Path(__file__).resolve().parents[1]
REPO_ID = "data602-group5-umd/software-vulnerabilities"
MANIFEST = "final_upload_manifest.json"
FORMAT = "DATA602_FINAL_HF_V1"
PRIMARY = "data/processed/final_dataset.csv"
PRODUCTS = "data/processed/final_cve_products.csv"
BUILD = "data/processed/final_build_metadata.json"
AUDIT = "data/processed/final_coverage_audit.json"
RAW_FILES = {
    "data/raw/cisa_kev.json",
    "data/raw/cisa_kev_metadata.json",
    "data/raw/nvd_pilot_metadata.json",
}
REQUIRED = RAW_FILES | {PRIMARY, PRODUCTS, BUILD, AUDIT}
PAGE = re.compile(
    r"data/raw/nvd_runs/[A-Za-z0-9_-]+/month_[0-9]{2}_offset_[0-9]{6}\.json"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_names(names):
    unique = set(names)
    require(len(names) == len(unique) == 35, "Expected 35 distinct data files.")
    require(REQUIRED <= unique, "Required final files are missing.")
    require(all(PAGE.fullmatch(name) for name in unique - REQUIRED),
            "Unexpected path in the final bundle.")


def contained_path(root, name):
    target = (root / name).resolve()
    require(target.is_relative_to(root / "data"), f"Path is outside data/: {name}")
    return target


def build_bundle():
    build_bytes = (ROOT / BUILD).read_bytes()
    audit_bytes = (ROOT / AUDIT).read_bytes()
    build = json.loads(build_bytes)
    audit = json.loads(audit_bytes)

    source_paths = list(build["input_sha256"])
    require(RAW_FILES <= set(source_paths), "Final build metadata is missing raw inputs.")
    require(all(name in RAW_FILES or PAGE.fullmatch(name) for name in source_paths),
            "Unexpected path in the recorded source files.")
    names = sorted(source_paths + [PRIMARY, PRODUCTS, BUILD, AUDIT])
    check_names(names)

    payloads = {name: contained_path(ROOT, name).read_bytes() for name in names}
    require(payloads[BUILD] == build_bytes and payloads[AUDIT] == audit_bytes,
            "Metadata changed while assembling the bundle.")
    expected = {
        **build["input_sha256"],
        PRIMARY: build["csv_sha256"],
        PRODUCTS: audit["product_csv_sha256"],
    }
    require(audit["primary_csv_sha256"] == expected[PRIMARY], "Primary CSV metadata mismatch.")
    for name, digest in expected.items():
        require(sha256(payloads[name]) == digest, f"Hash mismatch: {name}")

    data_size = sum(map(len, payloads.values()))
    manifest = {
        "format": FORMAT,
        "files": [
            {"path": name, "size_bytes": len(content), "sha256": sha256(content)}
            for name, content in payloads.items()
        ],
    }
    payloads[MANIFEST] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    card = (ROOT / "README_FINAL_HF.md").read_text(encoding="utf-8-sig")
    payloads["README.md"] = card.encode("utf-8")
    return payloads, data_size


def download_bundle(repo_id, revision, output):
    require(bool(re.fullmatch(r"[0-9a-f]{40}", revision or "")),
            "Provide the full Hugging Face commit hash with --revision.")
    info = HfApi(token=True).dataset_info(repo_id=repo_id, revision=revision)
    require(info.private is True and info.sha == revision,
            "Expected an exact revision of the private dataset repository.")

    def fetch(name):
        cached = hf_hub_download(
            repo_id=repo_id, repo_type="dataset", filename=name,
            revision=revision, token=True,
        )
        return Path(cached).read_bytes()

    manifest = json.loads(fetch(MANIFEST))
    require(manifest.get("format") == FORMAT, "Unexpected final manifest format.")
    entries = manifest["files"]
    check_names([entry["path"] for entry in entries])

    pending = []
    for entry in entries:
        name = entry["path"]
        require(type(entry["size_bytes"]) is int and entry["size_bytes"] >= 0,
                f"Invalid size for {name}")
        require(bool(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])),
                f"Invalid hash for {name}")
        target = contained_path(output, name)
        if target.exists():
            check_contents(target.read_bytes(), entry)
        else:
            pending.append((entry, target))

    for entry, target in pending:
        content = fetch(entry["path"])
        check_contents(content, entry)
        save_new_file(target, content)

    print(f"FINAL DOWNLOAD VERIFIED: {len(entries)} data files at {revision}")
    print(f"Files restored: {len(pending)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["dry-run", "upload", "download"])
    parser.add_argument("--repo-id", default=REPO_ID)
    parser.add_argument("--revision")
    parser.add_argument("--output-dir", type=Path, default=ROOT)
    args = parser.parse_args()

    if args.action == "download":
        download_bundle(args.repo_id, args.revision, args.output_dir.resolve())
        return

    payloads, data_size = build_bundle()
    print(f"Final bundle: {len(payloads) - 2} data files, {data_size / 2**20:.2f} MiB")
    if args.action == "dry-run":
        print("FINAL DRY RUN PASSED")
        return

    api = HfApi(token=True)
    info = check_repository(api, args.repo_id)
    operations = [
        CommitOperationAdd(path_in_repo=name, path_or_fileobj=content)
        for name, content in payloads.items()
    ]
    commit = api.create_commit(
        repo_id=args.repo_id, repo_type="dataset", revision="main",
        parent_commit=info.sha, operations=operations,
        commit_message="Publish validated DATA602 final dataset",
    )
    print(f"Hugging Face commit: {commit.oid}")
    verify_files(api, args.repo_id, commit.oid, payloads)
    print(f"FINAL UPLOAD VERIFIED: {len(payloads)} files at {commit.oid}")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"ERROR: {error}") from error
