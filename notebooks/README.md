# Pilot data quality analysis (Ronit Sikri)

Notebook: `pilot_quality_analysis.ipynb`
Input: frozen pilot `data/processed/pilot_dataset.csv` (HF revision ea5426f70abdae347968b12436f78811928e1c9b), plus `data/raw/nvd_pilot.json` and `data/processed/pilot_merge_metadata.json`.
The frozen CSV is never modified; all derived columns exist only in memory.

## How to run
1. Download the pilot with `scripts/download_hf.py` (see main README).
2. `pip install -r requirements-lock.txt -r requirements-analysis.txt`
3. Open the notebook, select the `.venv` kernel, then Restart and Run All.

Figures are saved to `figures/`.

## Contents
Duplicate checks; missing values; severity/CVSS distributions; score–label consistency;
vendor/product coverage; NVD analysis status; CVSS version/assessor; date and ID checks;
remediation signals; problems → changes table; limitations.