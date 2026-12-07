# Final data dictionary

## Primary table

`data/processed/final_dataset.csv` contains one row per CVE. CVSS base scores
are in points on a 0–10 scale. Empty CSV cells indicate unavailable or
inapplicable values as documented below. The literal `None` is a valid
severity label. Parse nonblank list cells as JSON and preserve the alignment
between the vendor and product lists.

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

## Linked product table

`data/processed/final_cve_products.csv` contains one row per distinct
CVE/vendor/product combination. At least one of the two names is present.

| Column | Type | Definition and missing values |
|---|---|---|
| `cve_id` | String | Required CVE ID that references the primary table. |
| `vendor` | String | Vendor name from the NVD CPE match. Blank if unavailable. |
| `product` | String | Product name from the same match. Blank if unavailable. |
| `product_source` | String | Required provenance label. The allowed value is `nvd_cpe`. |
