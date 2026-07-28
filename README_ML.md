# APT-Hunter — ML Suspicion Analyzer & Analyst Decision Support (Phase 2)

This document covers the ML/correlation/MITRE/mitigation **extension** added on top
of the existing APT-Hunter rule engine. The rule engine, CSV mode, and all
existing Excel worksheets are **unchanged** — the extension only *adds* a
`Possible_APTs` worksheet and an `ML SUMMARY` console block, and only when you
pass `--ml`.

> Nothing here automates system changes. The mitigation layer is **advisory
> only** (Analyst Decision Support). This is not an EDR.

---

## 1. Architecture

```
                         CSV Windows Event Logs
                                   │
                                   ▼
                      APT-Hunter Rule Engine            (unchanged)
                 (CSVDetection.py + CSVProcess.py)
                                   │
                                   ▼
                    allresults  (unified detections)     ── existing sheets + TimeSketch (unchanged)
                                   │   (only when --ml)
                                   ▼
        ┌───────────────────────── ML Suspicion Analyzer ─────────────────────────┐
        │  FeatureExtractor ──► CorrelationEngine (temporal features)              │
        │        │                                                                 │
        │        ▼                                                                 │
        │  MLPredictor  (RandomForest  OR  heuristic fallback)                     │
        │        │  produces PredictionResult                                      │
        │        ▼                                                                 │
        │  MitreMapper  ──►  DecisionSupport (risk + investigation + mitigation)   │
        └───────────────────────────────────┬─────────────────────────────────────┘
                                             ▼
                              Excel worksheet:  Possible_APTs
                              Console block:    ML SUMMARY
```

`PredictionResult` (in `lib/ml/MLPredictor.py`) is the **shared object** carried
through every stage: Detection → Correlation → ML → MITRE → Mitigation → Excel.
Future modules consume it without modifying earlier stages.

---

## 2. New files

| File | Purpose |
|------|---------|
| `lib/config.py` | Central configuration (thresholds, correlation window, heuristic/risk weights). No hardcoded constants elsewhere. |
| `lib/correlation/__init__.py`, `lib/correlation/CorrelationEngine.py` | Lightweight temporal correlation (PowerShell→service, PS→registry→Defender, Office→PS, failed→success, suspicious chains). |
| `lib/ml/FeatureExtractor.py` *(upgraded)* | Registry-based features + categorical event-ID buckets + correlation features. |
| `lib/ml/MLPredictor.py` *(upgraded)* | RandomForest / heuristic scoring; extended `PredictionResult`; `save_model()` / `load_model()`. |
| `lib/ml/MLTrainer.py` *(upgraded)* | `train_model()`, severity-bootstrap option, joblib persistence. |
| `lib/ml/PossibleAPTReport.py` *(upgraded)* | Full pipeline orchestration + `ML SUMMARY` + 15-column sheet. |
| `lib/mitre/__init__.py`, `lib/mitre/MitreMapper.py` | Offline MITRE ATT&CK tactic/technique mapping. |
| `lib/mitigation/__init__.py`, `lib/mitigation/DecisionSupport.py` | Analyst Decision Support (issue, reason, investigation, manual mitigation, risk). |
| `lib/datasets/__init__.py`, `lib/datasets/DatasetLoader.py` | Pluggable loader converting public CSV APT datasets → internal features. |
| `README_ML.md` | This document. |

## 3. Modified files

| File | Change |
|------|--------|
| `APT-Hunter.py` | Added `--ml`, `--mlthreshold`, `--mlmodel` flags; one guarded hook in `report()` before `writer.close()` that adds the `Possible_APTs` sheet. Detection engine untouched. |
| `requirements.txt` | Added `scikit-learn`, `joblib`. |
| `lib/CSVDetection.py` | (Earlier phases) locale-independent dates + correctness fixes — unrelated to ML. |

---

## 4. Run commands

Normal run (no ML — behaves exactly as before):
```
python APT-Hunter.py -p wineventlog --csv -o TestRun
```

With the ML Suspicion Analyzer (adds `Possible_APTs` + `ML SUMMARY`):
```
python APT-Hunter.py -p wineventlog --csv -o TestRun_ML --ml
```

Tune the confidence threshold / choose a model:
```
python APT-Hunter.py -p wineventlog --csv -o TestRun_ML --ml --mlthreshold 0.8
python APT-Hunter.py -p wineventlog --csv -o TestRun_ML --ml --mlmodel lib/ml/models/rf_model.joblib
```

`wineventlog/` must contain **input** Windows event-log CSVs named like the
bundled collector produces: `Security.csv`, `System.csv`, `Sysmon.csv`,
`Windows_PowerShell.csv`, `Powershell_Operational.csv`, `LocalSessionManager.csv`,
`Windows_Defender.csv`, `TaskScheduler.csv`, `WinRM.csv`. (Output files such as
`*_TimeSketch.csv` are **not** inputs and are skipped by design.)

---

## 5. New dependencies

Only two, both lightweight and CPU-only (no deep learning, no GPU):
```
scikit-learn
joblib
```
Install everything:
```
pip install -r requirements.txt
```

---

## 6. How to train a model

`train_model()` / `predict()` / `save_model()` / `load_model()` are modular
(`lib/ml/MLTrainer.py`, `lib/ml/MLPredictor.py`).

Train from a labeled CSV (must contain a `label` column: 1 = APT/malicious,
0 = benign; columns may be raw events or pre-extracted features):
```
python -m lib.ml.MLTrainer path/to/dataset.csv --out lib/ml/models/rf_model.joblib
```

Bootstrap (weak labels from rule Severity, Critical/High = 1) when you have no
ground truth yet — **clearly a bootstrap, not research-grade**:
```
python -m lib.ml.MLTrainer Samples/Sample_TimeSketch.csv --bootstrap
```

Once a model exists at `lib/ml/models/rf_model.joblib`, `--ml` uses the
RandomForest automatically; otherwise it falls back to the heuristic scorer.

---

## 7. How to evaluate on public datasets

The extension is designed to consume public CSV APT datasets; **no dataset is
shipped and none is fabricated**. Download one yourself (respect its licence):

* **Unraveled** — search "Unraveled APT dataset" (host/network CSVs).
* **Windows-APT 2025** — a labeled Windows event-log CSV dataset (Kaggle / repo).
* Any Sysmon / Get-WinEvent CSV export **with a ground-truth label column**.

Convert an external dataset to internal features, then train:
```python
from lib.datasets import load_dataset
from lib.datasets.DatasetLoader import dataframe_for_training

# 1) inspect / convert (writes FEATURE_NAMES + label)
dataframe_for_training("unraveled.csv", adapter="unraveled", out_csv="train_ready.csv")

# 2) train
#    python -m lib.ml.MLTrainer train_ready.csv --out lib/ml/models/rf_model.joblib
```
If your dataset's columns differ, register a small adapter:
```python
from lib.datasets import register_adapter
def my_adapter(df):  # return internal-schema DataFrame incl. a 'label' column
    ...
register_adapter("mydataset", my_adapter)
```

---

## 8. Original vs enhanced APT-Hunter

Run both against the same input and compare:
```
python APT-Hunter.py -p wineventlog --csv -o Baseline          # original behaviour
python APT-Hunter.py -p wineventlog --csv -o Enhanced --ml      # + Possible_APTs
```
* `Baseline_Report.xlsx` and `Enhanced_Report.xlsx` are identical **except** the
  Enhanced workbook has one extra sheet, `Possible_APTs`.
* The `ML SUMMARY` block (Enhanced run only) reports engine used, events
  processed, feature vectors, predictions, events above threshold, highest/
  average confidence, and whether `Possible_APTs` was generated — and, if empty,
  explains exactly why.

---

## 9. Reproduce all results

```
# 1. install deps
pip install -r requirements.txt

# 2. (optional) train a model; otherwise heuristic fallback is used
python -m lib.ml.MLTrainer Samples/Sample_TimeSketch.csv --bootstrap

# 3. run enhanced analysis on your recognized input CSVs
python APT-Hunter.py -p wineventlog --csv -o TestRun_ML --ml

# 4. open TestRun_ML/TestRun_ML_Report.xlsx -> Possible_APTs sheet
#    read the ML SUMMARY printed at the end of the run
```

To validate the ML layer on the bundled real detection output directly:
```python
import pandas as pd
from lib.ml.PossibleAPTReport import analyze, results_to_dataframe
df = pd.read_csv("Samples/Sample_TimeSketch.csv")
results, flagged, stats = analyze(df, model_path="lib/ml/models/rf_model.joblib", threshold=0.70)
print(len(results), "scored;", len(flagged), "flagged;", stats)
results_to_dataframe(flagged).to_csv("possible_apts_preview.csv", index=False)
```

---

## 10. Configuration (no hardcoded constants)

Edit `lib/config.py` (or set the matching `APTH_*` environment variables):

| Setting | Default | Meaning |
|---------|---------|---------|
| `ML_THRESHOLD` | 0.70 | confidence cutoff for "Possible APT" |
| `CORRELATION_WINDOW_SECONDS` | 300 | temporal correlation window |
| `FAILED_LOGIN_BURST` | 5 | failed logins before a success is suspicious |
| `HEURISTIC_WEIGHTS` / `HEURISTIC_NORM` | — | heuristic scorer weights |
| `CORRELATION_WEIGHTS` / `CORRELATION_NORM` | — | correlation scoring |
| `RISK_WEIGHTS` / `RISK_BANDS` | — | risk score blend + bands |

CLI `--mlthreshold` / `--mlmodel` override the config at runtime.
