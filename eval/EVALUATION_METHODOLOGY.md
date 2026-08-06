# Evaluation Methodology & Results — Enhanced APT-Hunter

Dataset: **Windows-APT 2025** (Caldera-emulated APT scenarios, Sysmon + Wazuh,
102,011 events, 36 scenarios). All numbers below come from `eval/evaluate.py`
run on the real dataset; the detection pipeline was **frozen** (not modified)
for evaluation. Nothing here uses fabricated labels.

---

## 1. Ground-truth sufficiency determination (done FIRST, honestly)

We checked exactly what labels the dataset provides before choosing metrics.

| Ground truth available | Granularity | Source |
|---|---|---|
| Executed ATT&CK techniques per scenario | scenario-level | `scenario_manifest.csv` (230 full / **120 base** techniques) |
| Per-event Wazuh ATT&CK tag | event-level (tool-generated, 62.4% of events) | `_source.rule.mitre.id` |
| Per-event attack-vs-benign label | **NONE** | — (verified: no label/class/scenario column exists) |
| Benign / normal-activity events | **NONE** | dataset is 100% attack telemetry |

**Conclusion — what is and isn't computable:**

- **Precision, False-Positive-Rate, Accuracy at the EVENT level: NOT honestly
  computable** from this dataset. There is no per-event attack/benign label and
  no benign (true-negative) class, so a false-positive count has no valid
  denominator and calling every event "attack" would be false (attack captures
  contain benign OS noise). Reporting these would require fabricated labels — we
  do not.
- **Technique-level Precision / Recall / F1: COMPUTABLE** against the 120 executed
  base-techniques (real ground truth). Reported below.
- **Recall against the FULL executed set understates a host-log detector** (many
  executed techniques are network/C2/remote-discovery with no Windows-event
  signature). We therefore also report recall against the **observable**
  denominator: executed techniques that actually have host-log evidence
  (Wazuh-tagged), = **29** techniques.
- Everything on the six scientifically-valid axes the dataset *does* support —
  processing performance, detection coverage, alert prioritization, analyst
  workload reduction, confidence distribution, baseline-vs-enhanced — is reported.

---

## 2. Metrics & definitions

- **Technique P/R/F1** — detected technique set (baseline = ATT&CK IDs embedded in
  fired rule names; enhanced = + MITRE mapper feature inference) vs executed
  ground-truth techniques, matched at base-technique granularity.
- **Observable recall** — same, but denominator = executed techniques with
  host-log evidence (fair ceiling for a host-log tool).
- **Alert-prioritization lift** — P(flagged alert maps to an executed technique) ÷
  P(any detection maps to an executed technique). >1 means prioritization
  concentrates ATT&CK-relevant alerts.
- **Workload reduction** — 1 − (prioritized alerts ÷ detections), and ÷ raw events.
- **Confidence / risk distribution** — spread of ML confidence and risk bands.
- **Throughput** — events processed per second; wall-clock vs dataset size.

---

## 3. Results (real numbers)

### 3.1 Compatibility & robustness (original APT-Hunter vs enhanced)
| Metric | Original APT-Hunter | Enhanced |
|---|---|---|
| Windows-APT files ingested | 0 / 18 (Wazuh CSV unrecognized) | **18 / 18 (100%)** |
| Full-dataset run | worker crashes (IndexError/ParserError) | **0 crashes** |
| Detections retained on `combined.csv` | 41 (rest lost to crashes) | **936** |
| Events processed | — | 102,011 |

### 3.2 ATT&CK technique-level detection quality (vs ground truth)
| System | Precision | Recall (of 120) | F1 | Observable recall (of 29) |
|---|---|---|---|---|
| Baseline (rule engine) | 1.000 | 0.008 | 0.017 | 0.034 |
| **Enhanced (rules+ML+MITRE)** | 1.000 | **0.025** | **0.049** | **0.103** |
| Relative improvement | — | **+200%** | +188% | **+3.0×** |

Precision = 1.000 → the tool never claims a technique that was not executed
(no technique-level false positives). Absolute recall is low because APT-Hunter
is a host-log signature tool and the shipped model is a bootstrap; the enhanced
MITRE inference still triples observable coverage.

### 3.3 Alert prioritization
| Metric | Value |
|---|---|
| Prioritized alerts (Possible_APTs) | 9 |
| Flagged alerts mapping to an executed technique | 9 / 9 = 1.000 |
| Base rate over all 936 detections | 0.128 |
| **Prioritization lift** | **7.80×** |

### 3.4 Analyst workload reduction (triage funnel)
102,011 raw events → 936 rule detections → **9** prioritized Possible_APTs.
- Reduction vs all detections: **99.04%**
- Reduction vs raw events: **99.99%**

### 3.5 Confidence / risk distribution
936 scored events; ML confidence max 68.5%, mean 22.1%; risk bands: Medium 199,
Low 737 (figures: `fig_confidence_hist.png`, `fig_risk_bands.png`).

### 3.6 Processing performance / scalability
| Events | Seconds | Throughput (ev/s) |
|---|---|---|
| 693 | 0.13 | 5,360 |
| 3,868 | 0.62 | 6,263 |
| 19,229 | 1.19 | 16,153 |
| 102,011 | 3.12 | **32,696** |

Near-linear scaling; full dataset in ~3s (`fig_scaling.png`).

---

## 4. Benign data for Precision / FPR — assessment & recommendation

The event-level Precision/FPR gap can only be closed with benign data.

- **Your single normal Windows host's Event Viewer logs**: usable as a
  *supplementary* "operational FPR on one benign host" figure, but **not
  sufficient for a rigorous research FPR claim** — single host, single user,
  short duration, not a standard benchmark. Report it only with those caveats.
- **Recommended: use a recognized public dataset with benign Windows host
  telemetry** (verify current availability/licence, and expect a small
  column-mapping effort into the same internal schema):
  - **OTRF Security-Datasets / Mordor** — Windows Security + Sysmon, benign and
    attack captures.
  - **DARPA OpTC (Operationally Transparent Cyber)** — labelled benign+malicious
    Windows host telemetry (large).
  - **ADFA-WD** — Windows host-based IDS dataset (older, benign+attack).
  Once a benign set is converted, `eval/evaluate.py --benign <detections.csv>`
  computes FPR = alerts_on_benign ÷ benign_events, enabling event-level
  Precision, F1 and a full confusion matrix.

---

## 5. Recommended claims for the paper (defensible)
1. Enables analysis of a **modern Wazuh/EVTX-schema dataset the original tool
   cannot ingest (0 → 100%)**, crash-free at 102k events, ~32.7k events/s.
2. **99.0–99.99% analyst-workload reduction** via ML prioritization, with a
   **7.8× prioritization lift** toward ATT&CK-relevant alerts.
3. **+200% relative (3.0× observable) ATT&CK technique-recall** from the
   MITRE-mapping layer, at 1.000 technique precision.
State event-level Precision/FPR as **future work pending a benign corpus** — this
honesty strengthens, not weakens, the paper.

## 6. Threats to validity / limitations
- All-attack dataset ⇒ no event-level FP/precision (addressed above).
- The shipped RandomForest is a severity-bootstrap demo; a model trained on a
  properly labelled corpus would change §3.2/§3.5 — retrain before final numbers.
- Prioritization "technique relevance" depends on rule-name ATT&CK IDs being
  present; it measures concentration of ATT&CK-tagged alerts, not absolute truth.
- Throughput measured in a sandbox; absolute numbers are hardware-dependent (the
  scaling trend is the transferable result).

## 7. Reproduce
```
# enhanced full-dataset run (produces FullValidation_TimeSketch.csv)
python APT-Hunter.py -p run_full --csv -o FullValidation --ml --mlthreshold 0.6

# evaluation (frozen pipeline, read-only)
python eval/evaluate.py \
  --timesketch FullValidation/FullValidation_TimeSketch.csv \
  --manifest   Datasets/WindowsAPT2025/scenario_manifest.csv \
  --dataset-csv Datasets/WindowsAPT2025/combined.csv \
  --raw-events 102011 --threshold 0.6 --outdir eval_results
# optional, once benign detections exist:
#   ... --benign benign_TimeSketch.csv
```
Outputs: `technique_metrics.csv`, `observable_recall.csv`, `prioritization.csv`,
`workload_funnel.csv`, `score_distributions.csv`, `perf_scaling.csv`,
`summary.txt`, and `fig_*.png`.
