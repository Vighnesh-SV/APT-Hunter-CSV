#!/usr/bin/env python3
"""
evaluate.py - Publication-quality evaluation harness for the enhanced APT-Hunter.

This script is SEPARATE from the detection pipeline and imports the frozen
library read-only (lib.ml.PossibleAPTReport.analyze). It does not modify any
detection code.

It computes ONLY metrics that the Windows-APT 2025 dataset can support honestly:

  1. Ground-truth determination (what is / isn't computable, and why).
  2. ATT&CK technique-level Precision / Recall / F1  (baseline rule engine vs
     enhanced framework) against the scenario_manifest ground truth (230
     executed techniques). This is real ground truth, no fabricated labels.
  3. Alert prioritization / analyst-workload-reduction funnel.
  4. Confidence and risk-score distributions.
  5. Optional benign false-positive rate IF a benign CSV is supplied
     (--benign). Without it, event-level Precision/FPR/Accuracy are reported as
     NOT COMPUTABLE (all-attack dataset, no per-event labels, no benign class).

Outputs: CSVs + PNG figures under --outdir, plus a printed summary.

Usage:
  python eval/evaluate.py \
      --timesketch FullValidation/FullValidation_TimeSketch.csv \
      --manifest   <path>/scenario_manifest.csv \
      --raw-events 102011 --threshold 0.6 --outdir eval_results
"""
import os
import re
import sys
import csv
import argparse
from collections import Counter

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TID = re.compile(r'\bT\d{4}(?:\.\d{3})?\b', re.IGNORECASE)


def base_tech(t):
    """Normalize to base technique (T1059.003 -> T1059) for fair matching."""
    return t.upper().split(".")[0]


def load_ground_truth(manifest_path):
    """Executed techniques per scenario -> ground-truth set (base + full)."""
    man = pd.read_csv(manifest_path, dtype=str, keep_default_na=False)
    col = next((c for c in man.columns if "technique" in c.lower()), None)
    full, base = set(), set()
    for v in man[col]:
        for t in _TID.findall(v):
            full.add(t.upper())
            base.add(base_tech(t))
    return full, base, len(man)


def techniques_from_messages(messages):
    """Baseline: techniques the ORIGINAL rule engine surfaces = T-IDs embedded
    in rule names (the message column)."""
    base = set()
    for m in messages:
        for t in _TID.findall(str(m)):
            base.add(base_tech(t))
    return base


def prf(detected, truth):
    tp = len(detected & truth)
    fp = len(detected - truth)
    fn = len(truth - detected)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return dict(tp=tp, fp=fp, fn=fn, precision=precision, recall=recall, f1=f1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timesketch", required=True, help="enhanced run TimeSketch CSV (rule-engine detections)")
    ap.add_argument("--manifest", required=True, help="scenario_manifest.csv (ground truth)")
    ap.add_argument("--raw-events", type=int, default=0, help="raw events parsed (for the funnel)")
    ap.add_argument("--threshold", type=float, default=0.6)
    ap.add_argument("--model", default="lib/ml/models/rf_model.joblib")
    ap.add_argument("--benign", default=None, help="optional benign detections TimeSketch CSV for FPR")
    ap.add_argument("--dataset-csv", default=None,
                    help="optional raw dataset CSV to derive the OBSERVABLE technique "
                         "denominator (techniques with host-log evidence per Wazuh tags)")
    ap.add_argument("--outdir", default="eval_results")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from lib.ml.PossibleAPTReport import analyze
    from lib.mitre.MitreMapper import TECHNIQUES

    # ---- ground truth ----
    gt_full, gt_base, n_scen = load_ground_truth(args.manifest)

    # ---- OBSERVABLE denominator: techniques with actual host-log evidence ----
    # (Wazuh's own per-event ATT&CK tags in the raw dataset). This is the fair
    # denominator for a host-log detector, since many executed techniques
    # (network C2, remote discovery, ...) leave no Windows-event signature.
    observable = None
    if args.dataset_csv and os.path.exists(args.dataset_csv):
        obs = set()
        cols = ["_source.rule.mitre.id"]
        for ch in pd.read_csv(args.dataset_csv, usecols=lambda c: c in cols, dtype=str,
                              keep_default_na=False, encoding="utf-8-sig", chunksize=50000):
            for v in ch.iloc[:, 0] if ch.shape[1] else []:
                for t in _TID.findall(str(v)):
                    obs.add(base_tech(t))
        observable = obs & gt_base   # executed AND evidenced in host telemetry

    # ---- detections (enhanced run's rule-engine output = allresults) ----
    allresults = pd.read_csv(args.timesketch)
    n_detections = len(allresults)
    baseline_tech = techniques_from_messages(allresults.get("message", pd.Series([], dtype=str)))

    # ---- enhanced pipeline (read-only use of frozen library) ----
    results, flagged, stats = analyze(allresults, model_path=args.model, threshold=args.threshold)
    enhanced_tech = set()
    for r in results:
        for t in _TID.findall(str(r.mitre_techniques or "")):
            enhanced_tech.add(base_tech(t))

    # ---- (2) technique-level Precision/Recall/F1 vs ground truth ----
    base_m = prf(baseline_tech, gt_base)
    enh_m = prf(enhanced_tech, gt_base)
    with open(os.path.join(args.outdir, "technique_metrics.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["System", "TP", "FP", "FN", "Precision", "Recall", "F1",
                    "GT_techniques", "Detected_techniques"])
        for name, m, det in [("Baseline (rule engine)", base_m, baseline_tech),
                             ("Enhanced (rules+ML+MITRE)", enh_m, enhanced_tech)]:
            w.writerow([name, m["tp"], m["fp"], m["fn"],
                        round(m["precision"], 4), round(m["recall"], 4), round(m["f1"], 4),
                        len(gt_base), len(det)])

    # ---- (3) triage / workload-reduction funnel ----
    n_flagged = len(flagged)
    funnel = [("Raw events parsed", args.raw_events),
              ("Rule-engine detections", n_detections),
              ("Prioritized Possible_APTs", n_flagged)]
    with open(os.path.join(args.outdir, "workload_funnel.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["Stage", "Count"])
        for s, c in funnel:
            w.writerow([s, c])
    reduction_vs_detections = (1 - n_flagged / n_detections) * 100 if n_detections else 0.0
    reduction_vs_raw = (1 - n_flagged / args.raw_events) * 100 if args.raw_events else 0.0

    # ---- (4) confidence / risk distributions ----
    conf = [r.confidence for r in results]
    risk = [r.risk_score for r in results]
    bands = Counter(r.risk_band for r in results)
    pd.DataFrame({"confidence": conf, "risk_score": risk}).to_csv(
        os.path.join(args.outdir, "score_distributions.csv"), index=False)

    # ---- (5) optional benign FPR ----
    fpr_line = "FPR / event-level Precision: NOT COMPUTABLE (no benign class in dataset)"
    if args.benign and os.path.exists(args.benign):
        benign = pd.read_csv(args.benign)
        b_results, b_flagged, _ = analyze(benign, model_path=args.model, threshold=args.threshold)
        fpr = len(b_flagged) / len(b_results) if b_results else 0.0
        fpr_line = ("Benign FPR = %d/%d = %.4f (alerts raised on benign events)"
                    % (len(b_flagged), len(b_results), fpr))

    # ---- observable-denominator recall (fair for a host-log detector) ----
    obs_line = "Observable-denominator recall: N/A (pass --dataset-csv to enable)"
    obs_rows = []
    if observable:
        br = len(baseline_tech & observable) / len(observable)
        er = len(enhanced_tech & observable) / len(observable)
        obs_line = ("Observable recall (|executed techniques WITH host-log evidence|=%d): "
                    "baseline=%.3f  enhanced=%.3f" % (len(observable), br, er))
        obs_rows = [("Baseline", br), ("Enhanced", er)]
        with open(os.path.join(args.outdir, "observable_recall.csv"), "w", newline="") as f:
            w = csv.writer(f); w.writerow(["System", "Observable_Recall", "Observable_GT"])
            w.writerow(["Baseline", round(br, 4), len(observable)])
            w.writerow(["Enhanced", round(er, 4), len(observable)])

    # ---- alert-prioritization lift ----
    def _relevant(rs):
        n = 0
        for r in rs:
            ts = {base_tech(t) for t in _TID.findall(str(r.mitre_techniques or ""))}
            if ts & gt_base:
                n += 1
        return n
    flag_rel = _relevant(flagged)
    all_rel = _relevant(results)
    prio_prec = flag_rel / len(flagged) if flagged else 0.0
    base_rate = all_rel / len(results) if results else 0.0
    lift = (prio_prec / base_rate) if base_rate else 0.0
    with open(os.path.join(args.outdir, "prioritization.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Metric", "Value"])
        w.writerow(["Flagged alerts", len(flagged)])
        w.writerow(["Flagged mapping to executed technique", flag_rel])
        w.writerow(["Prioritized-alert technique relevance", round(prio_prec, 4)])
        w.writerow(["Base rate over all detections", round(base_rate, 4)])
        w.writerow(["Prioritization lift (x)", round(lift, 3)])

    # ================= figures =================
    # coverage bar
    plt.figure(figsize=(6, 4))
    labels = ["Precision", "Recall", "F1"]
    x = range(len(labels)); wdt = 0.35
    plt.bar([i - wdt/2 for i in x], [base_m[k.lower()] for k in labels], wdt, label="Baseline")
    plt.bar([i + wdt/2 for i in x], [enh_m[k.lower()] for k in labels], wdt, label="Enhanced")
    plt.xticks(list(x), labels); plt.ylim(0, 1); plt.ylabel("Score")
    plt.title("ATT&CK technique-level detection quality"); plt.legend()
    plt.tight_layout(); plt.savefig(os.path.join(args.outdir, "fig_technique_prf.png"), dpi=150); plt.close()

    # funnel bar (log scale)
    plt.figure(figsize=(6, 4))
    plt.bar([s for s, _ in funnel], [c for _, c in funnel], color=["#888", "#3b7", "#c33"])
    plt.yscale("log"); plt.ylabel("Count (log)"); plt.title("Analyst triage funnel")
    plt.xticks(rotation=15, ha="right"); plt.tight_layout()
    plt.savefig(os.path.join(args.outdir, "fig_workload_funnel.png"), dpi=150); plt.close()

    # confidence histogram
    if conf:
        plt.figure(figsize=(6, 4))
        plt.hist(conf, bins=20, color="#37a")
        plt.axvline(args.threshold * 100, color="red", ls="--", label="threshold")
        plt.xlabel("ML confidence (%)"); plt.ylabel("events"); plt.title("Confidence distribution")
        plt.legend(); plt.tight_layout()
        plt.savefig(os.path.join(args.outdir, "fig_confidence_hist.png"), dpi=150); plt.close()

    # risk bands
    if bands:
        plt.figure(figsize=(5, 4))
        order = [b for b in ["Critical", "High", "Medium", "Low"] if b in bands]
        plt.bar(order, [bands[b] for b in order], color=["#c33", "#e83", "#eb3", "#3b7"][:len(order)])
        plt.ylabel("events"); plt.title("Risk-band distribution"); plt.tight_layout()
        plt.savefig(os.path.join(args.outdir, "fig_risk_bands.png"), dpi=150); plt.close()

    # ================= summary =================
    lines = []
    P = lines.append
    P("=" * 64); P("APT-HUNTER ENHANCED - EVALUATION SUMMARY"); P("=" * 64)
    P("Scenarios (ground truth): %d | executed techniques: %d base / %d full"
      % (n_scen, len(gt_base), len(gt_full)))
    P("Rule-engine detections analysed: %d" % n_detections)
    P("")
    P("[Technique-level detection quality vs scenario ground truth]")
    P("  Baseline : P=%.3f R=%.3f F1=%.3f (TP=%d FP=%d FN=%d, %d techniques)"
      % (base_m["precision"], base_m["recall"], base_m["f1"], base_m["tp"], base_m["fp"], base_m["fn"], len(baseline_tech)))
    P("  Enhanced : P=%.3f R=%.3f F1=%.3f (TP=%d FP=%d FN=%d, %d techniques)"
      % (enh_m["precision"], enh_m["recall"], enh_m["f1"], enh_m["tp"], enh_m["fp"], enh_m["fn"], len(enhanced_tech)))
    if base_m["recall"]:
        P("  Recall improvement: +%.1f%% relative"
          % ((enh_m["recall"] - base_m["recall"]) / base_m["recall"] * 100))
    P("  " + obs_line)
    P("")
    P("[Alert prioritization]")
    P("  Prioritized-alert technique relevance : %.3f (%d/%d flagged map to an executed technique)"
      % (prio_prec, flag_rel, len(flagged)))
    P("  Base rate over all detections         : %.3f" % base_rate)
    P("  Prioritization lift                    : %.2fx" % lift)
    P("")
    P("[Analyst workload / triage funnel  @ threshold %.2f]" % args.threshold)
    for s, c in funnel:
        P("  %-28s %d" % (s, c))
    P("  Reduction vs all detections : %.2f%%" % reduction_vs_detections)
    if args.raw_events:
        P("  Reduction vs raw events     : %.2f%%" % reduction_vs_raw)
    P("")
    P("[Confidence] events=%d  max=%.1f%%  mean=%.1f%%"
      % (len(conf), max(conf) if conf else 0, (sum(conf)/len(conf)) if conf else 0))
    P("[Risk bands] " + ", ".join("%s=%d" % (b, bands[b]) for b in bands))
    P("")
    P("[Event-level Precision / FPR / Accuracy] " + fpr_line)
    P("=" * 64)
    summary = "\n".join(lines)
    print(summary)
    with open(os.path.join(args.outdir, "summary.txt"), "w") as f:
        f.write(summary + "\n")
    print("\nArtifacts written to %s/ (CSVs + PNG figures + summary.txt)" % args.outdir)


if __name__ == "__main__":
    main()
