# Condensed dataset datasheet

## Motivation and intended use

The dataset supports descriptive comparisons of severity, documented
exploitation, affected products, and remediation information across
publicly reported software vulnerabilities. It is intended for coursework
and reproducible analysis of data coverage.

## Composition and collection

The primary table has 5,000 unique CVEs and 18 columns. The linked table
contains 8,542 recorded vendor–product pairs across 3,204 CVEs. The sources
are NVD records published during 2025 UTC and CISA KEV catalog version
2026.10.23. Both sources were saved on October 23, 2026.

The NVD archive contained 49,972 CVEs. We excluded 1,821 rejected records,
retained all 197 eligible KEV-listed records, and sampled 4,803 of the 47,954
eligible records outside KEV without replacement using seed 602. The
sources were joined by exact CVE ID.

## Limitations

The sample's overall KEV share reflects the sampling design. Exploitation
status may be unknown for CVEs outside the saved catalog. CVSS versions and
assessors vary. Product coverage is missing for 1,796 CVEs, all marked
Deferred in this sample. NVD reference tags categorize links. Confirming
patch availability or affected versions requires additional evidence.

## Distribution and reproduction

The fixed release is pinned on [Hugging Face](https://huggingface.co/datasets/data602-group5-umd/software-vulnerabilities/tree/caa9c885c8742a82fd29e316c148b93ba282e6de).
Original pages, sampling metadata, and file hashes support reproduction.
See the [data access guide](data/README.md) and
[reproduction instructions](README.md#restore-and-verify-the-final-dataset).
