# Software Vulnerability Dataset

## Research Question
How do severity, exploitation status, affected products/vendors, and remediation information vary across publicly reported software vulnerabilities?

## Data Sources
- National Vulnerability Database (NVD)
- CISA Known Exploited Vulnerabilities (KEV)

## Unit of Analysis
One row represents one CVE (Common Vulnerabilities and Exposures) vulnerability.

## Current Status
Project Proposal and Pilot Plan

### Initial Dataset Schema

| Field               | Data Type | Description                                      |
|---------------------|-----------|--------------------------------------------------|
| cve_id              | String    | Unique CVE identifier                            |
| description         | Text      | Text summary of the vulnerability                |
| published_date      | Date      | Date published (YYYY-MM-DD)                      |
| last_modified_date  | Date      | Date last updated (YYYY-MM-DD)                   |
| cvss_score          | Float     | Base CVSS score                                  |
| severity            | String    | Category rating                                  |
| cwe_id              | String    | Weakness classification code                     |
| vendor              | String    | Vendor name extracted from CPE data              |
| product             | String    | Product name extracted from CPE data             |
| known_exploited     | Boolean   | True if present in CISA KEV, else False          |
| kev_date_added      | Date/Null | Date added to KEV catalog                        |
| remediation_action  | Text/Null | Action steps or notes listed in KEV              |
| source              | String    | Name of the originating data feed                |
| retrieved_at        | Datetime  | Timestamp of data fetch (YYYY-MM-DD HH:MM:SS)    |

# DATA602_Fall2026_Group5
