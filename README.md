# Integrated Zero-Trust-Based AI-Driven Framework for Adaptive Access Control in Multi-Cloud Environments

Code and data-processing artefacts for an MSc Cybersecurity dissertation (Victoria University),
supporting Appendix II (Links to Datasets) and Appendix IV (Python Machine Learning Pipeline)
of the research report.

## Contents

| File | Layer | Description |
|---|---|---|
| `isolation_forest_layer2.py` | Layer 2 – Behavioural Risk Evaluation | Isolation Forest trained on CERT Insider Threat Test Dataset (r4.2) features; produces `NormBehaviorRisk_ML` (0–10). |
| `random_forest_layer3.py` | Layer 3 – AI Threat Detection | Random Forest (binary + multiclass) trained on UNSW-NB15; produces `NormThreatRisk` (0–10). |
| `trust_score_engine_layer4.py` | Layer 4 – Adaptive Access Decision | Combines Layer 2/3 outputs into a 0–100 TrustScore and maps it to a Risk Category, Access Decision, and Enforcement Response. |
| `data/DATA_PREPARATION_WORKBOOK_ORGANISED.xlsx` | — | Consolidated data-preparation workbook: variable mapping, behavioural feature engineering, threat feature extraction, scenario validation, and sensitivity analysis (Models A/B/C). |

## Datasets used

- **CERT Insider Threat Test Dataset (r4.2)** — Carnegie Mellon University SEI.
  https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247 (DOI: 10.1184/R1/12841247)
- **UNSW-NB15** — UNSW Canberra Cyber Range Lab.
  https://research.unsw.edu.au/projects/unsw-nb15-dataset

## Trust formula (Model B)

```
TrustScore = 100 − ((0.6 × NormBehaviorRisk_ML) + (0.4 × NormThreatRisk)) × 10
```

Access tiers: **Allow** (>80), **Step-Up Authentication** (61–80), **Restrict** (41–60), **Deny** (≤40).

## Reproducibility

All models use `random_state=42`. Full pipeline scripts are retained by the researcher and
are available on request; the extracts above are the representative excerpts referenced in
the dissertation appendices.

## Citation

If referencing this repository, please cite the associated dissertation:
*An Integrated Zero-Trust-Based AI-Driven Framework for Adaptive Access Control in
Multi-Cloud Environments*, Victoria University, 2026.
