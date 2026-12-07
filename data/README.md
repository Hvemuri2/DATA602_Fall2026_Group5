# Dataset access and layout

The final release is hosted on [Hugging Face](https://huggingface.co/datasets/data602-group5-umd/software-vulnerabilities/tree/caa9c885c8742a82fd29e316c148b93ba282e6de).
The pinned revision is `caa9c885c8742a82fd29e316c148b93ba282e6de`. Follow the
[setup, download, and verification commands](../README.md#restore-and-verify-the-final-dataset)
from a clean checkout. The downloader restores the 35 data files and checks
their sizes and SHA-256 hashes against `final_upload_manifest.json`.

| Path relative to this folder | Contents |
|---|---|
| `raw/nvd_runs/` | 28 original NVD API response pages. |
| `raw/nvd_pilot_metadata.json` | Index to the complete NVD archive, with page paths, retrieval times, and hashes. |
| `raw/cisa_kev.json` and `raw/cisa_kev_metadata.json` | Saved CISA KEV catalog and its collection metadata. |
| `processed/final_dataset.csv` | Primary table with 5,000 CVEs and 18 columns. |
| `processed/final_cve_products.csv` | 8,542 linked vendor/product rows. |
| `processed/final_build_metadata.json` | Sample selection, provenance, and CSV hash. |
| `processed/final_coverage_audit.json` | Product coverage and remediation reference-tag counts. |
| `metadata/final_schema.md` | Sampling design and schema. |

The raw and processed files are excluded from Git. See the
[final data dictionary](../Data_Dictionary.md) for field meanings. The frozen
pilot can be restored separately at `ea5426f70abdae347968b12436f78811928e1c9b`.
