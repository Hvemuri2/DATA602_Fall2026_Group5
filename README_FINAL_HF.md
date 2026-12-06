---
pretty_name: DATA602 Group 5 Software Vulnerabilities
language:
  - en
size_categories:
  - 1K<n<10K
configs:
  - config_name: final
    default: true
    data_files:
      - split: train
        path: data/processed/final_dataset.csv
---

# Software Vulnerabilities Dataset

This private course dataset supports descriptive comparisons of severity,
affected products, and remediation information by CISA Known Exploited
Vulnerabilities (KEV) membership. The `train` split contains the full
analytic sample.

## Scope and files

The primary table contains 5,000 unique CVEs across 18 columns. NVD
published these CVEs during 2025. The NVD pages and CISA catalog were
saved on October 23, 2026. The sample includes all 197 eligible KEV-listed
CVEs and 4,803 CVEs outside KEV sampled without replacement with seed 602.

- `data/processed/final_dataset.csv` contains one row per CVE.
- `data/processed/final_cve_products.csv` contains 8,542 linked product rows.
- `data/processed/final_build_metadata.json` records selection and provenance.
- `data/processed/final_coverage_audit.json` records product and reference coverage.
- `final_upload_manifest.json` records file sizes and SHA-256 hashes for restoration.

## Use and limitations

Use within-group comparisons. The sample's overall KEV share reflects its
design. For records outside the saved KEV catalog, exploitation status may
be unknown. Product coverage is missing for 1,796 CVEs, all marked Deferred
by NVD in this sample. CVSS versions and assessors vary. NVD reference tags
describe linked material; patch availability requires separate evidence.

The frozen pilot remains available at revision
`ea5426f70abdae347968b12436f78811928e1c9b`. See the
[project repository](https://github.com/Hvemuri2/DATA602_Fall2026_Group5)
for setup, authenticated restoration, validation, and analysis.

## Sources

- [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

This product uses data from the NVD API but is not endorsed or certified by the NVD.
