# Final dataset design

## Sampling frame and selection

- Unit of analysis: one unique CVE ID per row.
- Frame: CVEs with an NVD publication date in calendar year 2025 UTC,
  from the 28 API response pages saved on October 23, 2026.
- KEV membership: exact CVE ID match to CISA catalog version `2026.10.23`.
- Eligibility: exclude NVD statuses `Reject` and `Rejected`, compared
  case-insensitively. Pilot CVEs remain eligible for the final sample.
- Inputs: the saved NVD pages listed in `data/raw/nvd_pilot_metadata.json`
  and `data/raw/cisa_kev.json`. Check source SHA-256 hashes before sampling.

| Group | Records in frame | Records selected | Inclusion fraction |
|---|---:|---:|---:|
| Eligible and KEV-listed | 197 | 197 | 197 / 197 |
| Eligible and absent from KEV | 47,954 | 4,803 | 4,803 / 47,954 |
| Rejected | 1,821 | 0 | Excluded |
| Total | 49,972 | 5,000 | |

Keep all eligible KEV-listed IDs. Draw the remaining IDs without replacement
using `random.Random(602).sample(sorted(non_kev_ids), 4803)` on Python 3.13.16.
Combine both groups and sort by CVE ID for export. Record selected IDs, seed,
Python version, pool sizes, input hashes, source retrieval timestamps, and
output hash in `data/processed/final_build_metadata.json`.

Report sample results with within-group denominators and explicit missingness.
KEV membership is measured as of the saved snapshot. Absence from KEV leaves
exploitation status unknown. The overall KEV share reflects the sampling design.

## Primary table

Path: `data/processed/final_dataset.csv`. UTF-8 CSV with the columns below
in order. Missing values use empty CSV cells. JSON lists may contain `null`
for an unknown component of a known vendor/product pair.

| Column | Type | Definition and missing values |
|---|---|---|
| `cve_id` | String | Unique NVD CVE identifier. Required. |
| `description` | Text | English NVD description. Blank if unavailable. |
| `published_date` | Date | NVD publication date in UTC, `YYYY-MM-DD`. Required. |
| `last_modified_date` | Date | NVD last-modified date in UTC, `YYYY-MM-DD`. Required. |
| `cvss_score` | Number | Selected CVSS base score, 0 to 10. Blank if unavailable. |
| `severity` | String | `None`, `Low`, `Medium`, `High`, or `Critical`, according to the selected CVSS version. Blank if no score. The literal `None` is a severity label. |
| `cwe_id` | JSON list | Sorted unique `CWE-` identifiers. Blank if none are available. |
| `vendor` | JSON list | NVD vendor names from vulnerable CPE matches. Blank when no usable pair is available. |
| `product` | JSON list | NVD product names aligned by position with `vendor`. Blank when no usable pair is available. |
| `known_exploited` | Boolean | `True` if listed in the frozen CISA KEV catalog, otherwise `False`. Required. |
| `kev_date_added` | Date | CISA catalog addition date, `YYYY-MM-DD`. Blank outside KEV. |
| `remediation_action` | Text | CISA `requiredAction` text. Blank outside KEV. |
| `source` | String | `NVD; CISA KEV`, the sources used for the record and membership check. Required. |
| `retrieved_at` | Datetime | Original NVD page retrieval time in UTC, `YYYY-MM-DD HH:MM:SS`. Required. |
| `nvd_status` | String | NVD `vulnStatus` from the saved record. Blank if unavailable. |
| `cvss_version` | String | Version of the selected assessment: `3.1`, `3.0`, `4.0`, or `2.0`. Blank if no assessment was selected. |
| `cvss_source` | String | Source identifier from the selected assessment. Blank if unavailable. |
| `cvss_source_type` | String | The selected assessment's NVD `type`, typically `Primary` or `Secondary`. Blank if unavailable. |

Use the existing CVSS selection order of 3.1, 3.0, 4.0, then 2.0. Within a
version, prefer NVD, then Primary, then apply the existing deterministic
tie-break. Export score, severity, version, source, and type from that selection.

## Linked product table

Planned path: `data/processed/final_cve_products.csv`.
Columns in order: `cve_id`, `vendor`, `product`, `product_source`.

One row per distinct CVE/vendor/product pair from vulnerable NVD CPE matches.
`cve_id` references the primary table. A missing vendor or product uses an empty
cell. Each row must have at least one populated name. Use `nvd_cpe` as the source
for these rows. Count a vendor once per CVE in vendor-level summaries. The saved
raw CPE configurations retain version ranges and configuration logic.

Evaluate CNA product data as a possible fallback and measure coverage by NVD
status and KEV group. Evaluate NVD patch and advisory reference tags as indicators
of tagged references. Document the evidence before extending either table.
