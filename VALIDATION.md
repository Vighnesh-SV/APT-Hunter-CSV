# APT-Hunter — Validation Phase Notes (Tasks 1–4)

This document records the debugging/validation work. No new detection logic, ML
models, MITRE mappings, or mitigation logic were added — only instrumentation
and an ingestion fix required to complete the tasks.

---

## TASK 1 — Why `Possible_APTs` was empty on native Windows logs

### The pipeline, stage by stage

```
raw CSV rows ──parse──► rule engine ──allresults──► ML layer ──threshold──► Possible_APTs
                         (detections)   (features →                (flagged)
                                         correlation →
                                         RandomForest/heuristic →
                                         MITRE → decision support)
```

The **ML layer only ever sees events the rule engine already flagged**
(`allresults`). It never sees raw events. So there are exactly two places an
event can be discarded before reaching `Possible_APTs`:

1. **Rule stage** — a parsed event does not match any APT-Hunter rule, so it
   never enters `allresults` and the ML layer never sees it.
2. **Threshold stage** — an event *is* in `allresults`, is scored, but its
   confidence is below `--mlthreshold` (default 70%).

### What the instrumentation proves

The `ML SUMMARY` block now prints a count at every stage:

```
Events Parsed (raw rows)        # rows read from recognized inputs
Rule Engine Detections          # events that matched a rule  = entered ML
Dataset Events Loaded           # events from recognized public datasets
Events Passed to ML             # rule detections + dataset events
Feature Vectors Extracted
Correlation Results (hits)
PredictionResults Created
Filtered by Heuristic (score=0) # scored but had no suspicious indicator
Filtered by Threshold (<N%)     # scored below the cutoff
Events Written to Possible_APTs
Highest / Average Confidence
```

Observed on a **benign** native export (16 rows):

```
Events Parsed (raw rows)       : 16
Rule Engine Detections         : 0        <-- discarded at the RULE stage
Events Passed to ML            : 0
Possible_APTs Generated        : No (0 rows)
```

Observed on a **malicious** native export (encoded PowerShell + Mimikatz):

```
Rule Engine Detections         : 6
Events Passed to ML            : 6
Events Written to Possible_APTs: 6
Possible_APTs Generated        : Yes (6 rows)
```

### Conclusion (precise stage)

`Possible_APTs` is empty for one of two reasons, now shown explicitly:

* **`Rule Engine Detections : 0`** → the logs are benign / did not trigger any
  rule; nothing reaches the ML layer. (This is the normal case for a clean
  personal machine.)
* **`Rule Engine Detections : N>0` but `Events Written : 0`** → events reached
  the ML layer but were removed at the **threshold** stage (their confidence was
  below the cutoff). The summary prints the highest confidence so you can see how
  far below the cutoff they were, and suggests lowering `--mlthreshold` or
  training a model.

There was **no silent bug** in feature extraction, correlation, or prediction —
they run on every event that reaches them. The instrumentation removes the
guesswork by naming the responsible stage every run.

---

## TASK 2 — DatasetLoader integration (Windows-APT 2025 `combined.csv`)

### The bug

`csv_auto_detect()` classified inputs purely by **file name** (must contain
`security`, `system`, `sysmon`, …). `combined.csv` matched nothing, so it printed
`Skipping unrecognized CSV log file` and never reached `DatasetLoader` — which
existed but was never called from the ingestion flow.

### The fix

Ingestion now has a three-way decision (no renaming required):

```
known Windows log filename   → existing rule-engine parser   (unchanged)
unknown filename             → DatasetLoader.recognize()
      recognized dataset     → to_internal_events() → feed ML pipeline
      unrecognized           → skip (as before)
```

`DatasetLoader.recognize(path)` returns an adapter name when the file has a known
dataset filename hint (e.g. `combined`, `windows-apt`, `unraveled`) **or** exposes
both an event-ID column and a message/details column. `to_internal_events()` then
maps the dataset columns (via alias table) into the same internal event schema
`allresults` uses, so the events flow through correlation → ML → MITRE → decision
support and appear in `Possible_APTs`. Existing worksheets are untouched; dataset
events surface only in `Possible_APTs`.

Validated (synthetic fixture mimicking the schema — the real dataset must be
downloaded separately):

```
Recognized dataset (windows_apt adapter): apt2025/combined.csv -> 40 events
Dataset Events Loaded          : 40
Events Passed to ML            : 40
Events Written to Possible_APTs : 16   (heuristic, threshold 0.6)
```

---

## TASK 3 — Validation of both workflows

| Stage | A) Native export (malicious) | B) Windows-APT dataset |
|-------|------------------------------|------------------------|
| Events parsed | ✔ 3 | ✔ 40 |
| Rule engine receives events | ✔ 6 detections | ✔ 40 dataset events into ML |
| Correlation executes | ✔ 3 hits | ✔ 4 hits |
| ML executes | ✔ 6 predictions | ✔ 40 predictions |
| MITRE mapping executes | ✔ (e.g. T1059.001 / Execution) | ✔ |
| Decision Support executes | ✔ issue+investigation+mitigation+risk | ✔ |
| `Possible_APTs` populated | ✔ 6 rows | ✔ 16 rows |
| Default run (no `--ml`) | ✔ 19 sheets, no `Possible_APTs` | ✔ 19 sheets, no `Possible_APTs` |

---

## TASK 4 — What changed and why it works

### Files modified

| File | Change |
|------|--------|
| `APT-Hunter.py` | `csv_auto_detect()` now falls back to `DatasetLoader.recognize()`/`to_internal_events()` for unknown filenames; collects dataset events; counts parsed rows; the `report()` ML hook merges dataset events into the ML input and passes per-stage counts. No detection-engine code changed. |
| `lib/ml/PossibleAPTReport.py` | `analyze()` now also returns a per-stage `stats` dict; `ML SUMMARY` prints the full stage-by-stage breakdown and, when empty, names the responsible stage (rule vs threshold). |
| `lib/datasets/DatasetLoader.py` | Added `recognize()` and `to_internal_events()`; factored the column-alias table to module level; fixed a pandas `.view` deprecation. |
| `lib/datasets/__init__.py` | Export `recognize`, `to_internal_events`. |
| `README_ML.md` | Updated the `analyze()` example to the 3-tuple return. |

### Why the fix works

* **Task 1:** the empty result was never a hidden failure — it is a natural
  consequence of the ML layer consuming only rule-matched events. The
  instrumentation makes the discard stage explicit on every run, satisfying
  "identify the precise stage" rather than reporting "0 predictions".
* **Task 2:** files are no longer rejected on filename alone. Unknown files get a
  second chance via `DatasetLoader`, and recognized datasets are converted into
  the exact internal representation the pipeline already consumes, so everything
  downstream (correlation, ML, MITRE, mitigation, Excel) works unchanged.

### How to reproduce

```
pip install -r requirements.txt

# A) Native Windows Event Viewer CSV export (place Security.csv etc. in wineventlog/)
python APT-Hunter.py -p wineventlog --csv -o NativeRun --ml
#   -> read the ML SUMMARY: if "Rule Engine Detections : 0" the logs are benign;
#      if >0 but "Events Written : 0" the drop is at the threshold stage.

# B) Windows-APT 2025 dataset (download the real combined.csv yourself)
python APT-Hunter.py -p path/to/windows-apt-2025 --csv -o AptRun --ml --mlthreshold 0.6
#   -> "Recognized dataset (... adapter): .../combined.csv -> N events"
#   -> Possible_APTs is populated; open AptRun/AptRun_Report.xlsx

# Default (no --ml) stays byte-identical: 19 sheets, no Possible_APTs.
python APT-Hunter.py -p wineventlog --csv -o Baseline
```

> Note: the synthetic `combined.csv` used during validation is a **test fixture**
> that mimics the dataset schema. It is not the real Windows-APT 2025 data and no
> real dataset or trained model was fabricated.
