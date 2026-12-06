# DATA602 Group 5 — Collection and Analysis Pipeline

This repository contains the collection, validation, transfer, and analysis code for our final software vulnerability dataset and its frozen pilot.

See the [Hugging Face dataset card](https://huggingface.co/datasets/data602-group5-umd/software-vulnerabilities) for the dataset description, field definitions, sampling method, and limitations.

## Final dataset

This project combines National Vulnerability Database (NVD) records
published in 2025 with the Cybersecurity and Infrastructure Security
Agency's Known Exploited Vulnerabilities (KEV) catalog. Both sources were
saved on October 23, 2026. The dataset supports descriptive comparisons
of severity, affected products, and remediation information.

The primary CSV contains **5,000 unique CVEs across 18 columns**. We kept
all 197 eligible KEV-listed CVEs and sampled 4,803 eligible CVEs outside
KEV without replacement using seed 602. The linked product table contains
**8,542 rows**. The final data bundle contains **35 data files totaling
213.09 MiB**.

- [Pinned private Hugging Face release](https://huggingface.co/datasets/data602-group5-umd/software-vulnerabilities/tree/caa9c885c8742a82fd29e316c148b93ba282e6de)
- [Final sampling design and field definitions](data/metadata/final_schema.md)
- [Final analysis notebook](scripts/final_analysis.ipynb)

### Restore and verify the final dataset

Use a clean GitHub checkout, **Python 3.13.16**, and an account with read
access to the private Hugging Face dataset. From the repository root in
PowerShell, run:

```powershell
py -3.13 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt -r requirements-analysis.txt
& .\.venv\Scripts\hf.exe auth login
& .\.venv\Scripts\python.exe -B .\scripts\transfer_final_hf.py download --revision caa9c885c8742a82fd29e316c148b93ba282e6de
& .\.venv\Scripts\python.exe -B .\scripts\build_final.py --verify
& .\.venv\Scripts\python.exe -B .\scripts\build_final_products.py --verify
```

The download checks file sizes and SHA-256 hashes. Both verification
commands rebuild the outputs from the saved sources and compare them byte
for byte with the downloaded copies. Run the build commands without
`--verify` to write the rebuilt outputs to disk.

### Reproduce the final figures

Open `scripts/final_analysis.ipynb` in VS Code, select the checkout's
`.venv` kernel, and choose **Restart Kernel and Run All**. The notebook
writes the severity, product coverage, and top-vendor figures to `figures/final/`.

### Interpretation

Use within-group percentages because the overall KEV share reflects how
the sample was drawn. Exploitation status may be unknown for CVEs absent
from the saved KEV catalog. Product coverage varies with NVD status,
and a reference tagged as a patch requires separate evidence to confirm
patch availability.

### Sources

- [NVD Vulnerabilities API](https://nvd.nist.gov/developers/vulnerabilities)
- [NVD vulnerability status definitions](https://nvd.nist.gov/vuln/vulnerability-status)
- [NVD reference-tag documentation](https://nvd.nist.gov/general/FAQ-Sections/CVE-FAQs)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST CVSS specifications](https://www.first.org/cvss/)
- [Official CVE List](https://github.com/CVEProject/cvelistV5)

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Pilot pipeline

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

An NVD API key is optional. Collection works without one.

Live sources change, so fresh collection may produce different results. Use the frozen revision above to reproduce the existing analysis.

## AI Usage Disclosure

AI was used to make changes to README files, and suggest naming conventions across documentation. It was also used to generate larger scripts, including download, upload, and testing scripts, to help ensure pipeline reliability. Additionally, AI helped generate templates for collection and merging scripts, correct mistakes, and debug individual scripts. It was occasionally used for line-by-line code completion suggestions and as a reference for syntax.
