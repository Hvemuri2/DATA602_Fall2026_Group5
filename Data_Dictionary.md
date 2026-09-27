# Data Dictionary

| Field               | Data Type   | Definition                                                     | Format / Allowed Values      |
|---------------------|-------------|----------------------------------------------------------------|------------------------------|
| cve_id              | String      | Unique identifier assigned to a vulnerability                  | CVE-YYYY-NNNN...             |
| description         | Text        | Text summary describing the vulnerability                      | Free text                    |
| published_date      | Date        | Date the vulnerability was first published                     | YYYY-MM-DD                   |
| last_modified_date  | Date        | Date the vulnerability record was most recently updated        | YYYY-MM-DD                   |
| cvss_score          | Float       | Base CVSS severity score                                       | 0.0-10.0                     |
| severity            | String      | Severity category associated with the CVSS score               | Low, Medium, High, Critical  |
| cwe_id              | String      | CWE identifier describing the weakness type                    | CWE-NNN                      |
| vendor              | String      | Name of the vendor associated with the affected product        | Text                         |
| product             | String      | Name of the affected software or product                       | Text                         |
| known_exploited     | Boolean     | Indicates whether the vulnerability appears in the CISA KEV    | True | False                 | 
| kev_date_added      | Date | Null | Date the vulnerability was added to the CISA KEV catalog       | YYYY-MM-DD                   |
| remediation_action  | Text | Null | Recommended remediation or mitigation action listed in KEV     | Free text                    |
| source              | String      | Name of the source from which the record or field was obtained | NVD, CISA KEV                |
| retrieved_at        | Datetime    | Timestamp showing when the data was collected                  | YYYY-MM-DD HH:MM:SS          |