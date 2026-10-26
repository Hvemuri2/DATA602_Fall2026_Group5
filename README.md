# DATA602 Group 5 — Collection and Analysis Pipeline

This repository contains the collection, merging, validation, dataset-transfer, and pilot-analysis code for our software vulnerability project.

See the [Hugging Face dataset card](https://huggingface.co/datasets/data602-group5-umd/software-vulnerabilities) for the dataset description, field definitions, sampling method, and limitations.

## Pipeline

| Component                                | Purpose                                                                   |
| ---------------------------------------- | ------------------------------------------------------------------------- |
| `scripts/collect_cisa.py`                | Download the CISA KEV catalog and save retrieval metadata.                |
| `scripts/collect_nvd.py`                 | Collect NVD records, preserve API responses, and select the pilot sample. |
| `scripts/merge_datasets.py`              | Join records by CVE ID and produce the CSV and merge metadata.            |
| `scripts/validate_pilot.py`              | Check data structure, sampling, source records, labels, and hashes.       |
| `scripts/upload_hf.py`                   | Upload and verify the dataset bundle in private Hugging Face storage.     |
| `scripts/download_hf.py`                 | Restore and verify a specific dataset revision.                           |
| `notebooks/pilot_quality_analysis.ipynb` | Analyze data quality and generate figures.                                |

Raw and processed datasets are stored on private Hugging Face storage and excluded from Git.

## 1. Set up the environment

Requirements: Git, Python 3.13, access to this repository, and read access to the private Hugging Face dataset.

Run these commands in Windows PowerShell:

```powershell
git clone https://github.com/Hvemuri2/DATA602_Fall2026_Group5.git
Set-Location DATA602_Fall2026_Group5

py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt -r requirements-analysis.txt
```

`requirements.txt` lists the main pipeline dependencies. `requirements-lock.txt` pins their versions, and `requirements-analysis.txt` adds the notebook dependencies.

## 2. Download and validate the frozen pilot

Log in using your own Hugging Face token with read access to the dataset. Credentials are stored outside this repository.

```powershell
.\.venv\Scripts\hf.exe auth login

$env:HF_REPO_ID = "data602-group5-umd/software-vulnerabilities"
$env:HF_REVISION = "ea5426f70abdae347968b12436f78811928e1c9b"

.\.venv\Scripts\python.exe scripts/download_hf.py
.\.venv\Scripts\python.exe scripts/validate_pilot.py
```

The downloader verifies file sizes and SHA-256 hashes. Matching local files are retained; conflicting files cause it to stop.

## 3. Reproduce the analysis

Open `notebooks/pilot_quality_analysis.ipynb` in VS Code with the Python and Jupyter extensions.

Select the `.venv` Python kernel, use `notebooks/` as the working directory, then choose **Restart Kernel and Run All**.

The notebook produces quality summaries and saves:

- `figures/severity_by_kev.png`
- `figures/vendor_coverage_by_kev.png`
- `figures/top_vendors.png`

Derived analysis columns remain in memory; the frozen CSV is not modified.

## 4. Run a fresh collection

Use a separate clone to preserve the frozen pilot. From the repository root, run:

```powershell
.\.venv\Scripts\python.exe scripts/collect_cisa.py
.\.venv\Scripts\python.exe scripts/collect_nvd.py
.\.venv\Scripts\python.exe scripts/merge_datasets.py
.\.venv\Scripts\python.exe scripts/validate_pilot.py
```

An NVD API key is optional. Collection works without one and spaces requests to respect rate limits.

Live sources change, so fresh collection may produce different results. Use the frozen revision above to reproduce the existing analysis.

## AI Usage Disclosure

AI was used to make changes to README files, generate metadata for README files, and suggest naming conventions across documentation. It was also used to generate larger scripts, including download, upload, and testing scripts, to help ensure pipeline reliability. Additionally, AI helped generate templates for collection and merging scripts, correct mistakes, and debug individual scripts. It was occasionally used for line-by-line code completion suggestions and as a reference for syntax.
