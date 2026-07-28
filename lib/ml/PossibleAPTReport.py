"""
PossibleAPTReport.py
====================

The ONLY adapter APT-Hunter touches. It orchestrates FeatureExtractor ->
MLPredictor and writes a single `Possible_APTs` worksheet into the already-open
xlsxwriter workbook. Everything is guarded: any failure (missing deps, empty
input, scoring error) is logged and swallowed so the existing report is never
broken.

APT-Hunter core depends only on this module's one function; it knows nothing
about the feature/model internals.
"""

import pandas as pd

from lib import mlconfig as config

DEFAULT_THRESHOLD = config.ML_THRESHOLD
DEFAULT_MODEL_PATH = config.ML_MODEL_PATH
SHEET_NAME = config.POSSIBLE_APTS_SHEET

# Full analyst-facing column layout (Phase 2).
REPORT_COLUMNS = [
    "Timestamp", "Computer", "User", "EventID", "Prediction", "Confidence",
    "Risk Score", "Reason", "Correlated Events", "MITRE Tactic",
    "MITRE Technique", "Suggested Investigation", "Suggested Manual Mitigation",
    "Matched Existing Rule", "Notes",
]


def results_to_dataframe(results):
    """Project a list[PredictionResult] into the worksheet's column layout."""
    rows = []
    for r in results:
        rows.append({
            "Timestamp": r.timestamp,
            "Computer": r.computer,
            "User": r.user,
            "EventID": r.event_id,
            "Prediction": r.prediction,
            "Confidence": r.confidence,
            "Risk Score": r.risk_score,
            "Reason": r.issue + (": " if r.issue and r.reason else "") + r.reason,
            "Correlated Events": r.correlated_events,
            "MITRE Tactic": r.mitre_tactic,
            "MITRE Technique": r.mitre_technique,
            "Suggested Investigation": r.suggested_investigation,
            "Suggested Manual Mitigation": r.suggested_mitigation,
            "Matched Existing Rule": r.matched_existing_rule,
            "Notes": r.notes,
        })
    return pd.DataFrame(rows, columns=REPORT_COLUMNS)


def analyze(allresults, model_path=DEFAULT_MODEL_PATH, threshold=DEFAULT_THRESHOLD):
    """Full ML pipeline: features+correlation -> prediction -> MITRE -> decision
    support/risk. Returns (all_results, flagged_results). PredictionResult is the
    shared object carried through every stage.
    """
    from lib.ml.FeatureExtractor import extract
    from lib.ml.MLPredictor import predict
    from lib.mitre.MitreMapper import map_prediction
    from lib.mitigation.DecisionSupport import enrich

    features_df, meta_df = extract(allresults)
    results = predict(features_df, meta_df, model_path=model_path, threshold=threshold)

    # enrich every result (MITRE + decision support + risk) so downstream
    # consumers get a fully-populated shared object.
    for r in results:
        map_prediction(r)
        enrich(r)

    flagged = [r for r in results
               if r.prediction == "Possible APT" and r.confidence >= threshold * 100.0]

    # Per-stage diagnostics so we can pinpoint exactly where events drop.
    correlation_hits = sum(1 for r in results if r.correlated_events)
    zero_score = sum(1 for r in results if float(r.suspicion_score or 0.0) == 0.0)
    below_threshold = len(results) - len(flagged)
    stats = {
        "rule_detections": len(allresults),
        "feature_vectors": len(features_df),
        "predictions": len(results),
        "correlation_hits": correlation_hits,
        "passed_to_ml": len(features_df),
        "filtered_by_threshold": below_threshold,
        "filtered_by_heuristic_zero": zero_score,
        "written": len(flagged),
        "scorer": results[0].scorer if results else "n/a",
    }
    return results, flagged, stats


def _print_ml_summary(results, flagged, stats, threshold, events_parsed=None):
    """Print the ML SUMMARY diagnostics block with per-stage counts so the exact
    stage where events are discarded is visible. When nothing is flagged, it
    explains precisely why."""
    scorer_map = {"model": "Random Forest", "heuristic": "Heuristic"}
    engine = scorer_map.get(stats.get("scorer"), "Heuristic") if results else "n/a (no events)"
    confidences = [r.confidence for r in results]
    highest = max(confidences) if confidences else 0.0
    average = (sum(confidences) / len(confidences)) if confidences else 0.0
    rule_detections = stats.get("rule_detections", 0)
    parsed_str = ("%d" % events_parsed) if events_parsed is not None else "n/a (upstream)"

    print("\n==============================")
    print("ML SUMMARY")
    print("==============================")
    print("Prediction Engine Used        : %s" % engine)
    print("Events Parsed (raw rows)      : %s" % parsed_str)
    print("Rule Engine Detections        : %d" % rule_detections)
    print("Dataset Events Loaded         : %d" % stats.get("dataset_events", 0))
    print("Events Passed to ML           : %d" % stats.get("passed_to_ml", 0))
    print("Feature Vectors Extracted     : %d" % stats.get("feature_vectors", 0))
    print("Correlation Results (hits)    : %d" % stats.get("correlation_hits", 0))
    print("PredictionResults Created     : %d" % stats.get("predictions", 0))
    print("Filtered by Heuristic (score=0): %d" % stats.get("filtered_by_heuristic_zero", 0))
    print("Filtered by Threshold (<%.0f%%)   : %d"
          % (threshold * 100.0, stats.get("filtered_by_threshold", 0)))
    print("Events Written to Possible_APTs: %d" % stats.get("written", 0))
    print("Highest Confidence            : %.2f%%" % highest)
    print("Average Confidence            : %.2f%%" % average)
    print("Possible_APTs Generated       : %s (%d rows)"
          % ("Yes" if flagged else "No", len(flagged)))

    if not flagged:
        print("------------------------------")
        if rule_detections == 0:
            print("Possible_APTs is EMPTY because 0 events reached the ML layer (rule")
            print("engine produced 0 detections and no dataset events were loaded).")
            print("Check that inputs are recognized Windows event-log CSVs (Security.csv,")
            print("System.csv, Sysmon.csv, ...) or a DatasetLoader-recognized dataset.")
        else:
            print("Possible_APTs is EMPTY at the THRESHOLD stage: %d events were scored"
                  % stats.get("predictions", 0))
            print("but none reached the %.0f%% confidence cutoff (highest was %.2f%%)."
                  % (threshold * 100.0, highest))
            print("This is expected on benign logs. To surface lower-confidence events,")
            print("lower --mlthreshold, or train a RandomForest model with --mlmodel.")
    print("==============================\n")


def add_possible_apts_sheet(writer, allresults, threshold=DEFAULT_THRESHOLD,
                            model_path=DEFAULT_MODEL_PATH, sheet_name=SHEET_NAME,
                            events_parsed=None, rule_detections=None, dataset_events=0):
    """Write the Possible_APTs sheet into an open ExcelWriter. Never raises.

    Always prints the ML SUMMARY diagnostics block. Returns the list of flagged
    PredictionResult (possibly empty); returns [] on any error.

    rule_detections/dataset_events let the caller report the exact split of what
    entered the ML layer (rule-engine hits vs recognized public-dataset events).
    """
    try:
        total_in = 0 if allresults is None else len(allresults)
        if total_in == 0:
            results_to_dataframe([]).to_excel(writer, sheet_name=sheet_name, index=False)
            _print_ml_summary([], [], {"rule_detections": 0, "dataset_events": dataset_events},
                              threshold, events_parsed)
            return []

        results, flagged, stats = analyze(allresults, model_path=model_path,
                                          threshold=threshold)
        # report the accurate rule-vs-dataset split when the caller provided it
        if rule_detections is not None:
            stats["rule_detections"] = rule_detections
        stats["dataset_events"] = dataset_events
        df = results_to_dataframe(flagged)
        df.to_excel(writer, sheet_name=sheet_name, index=False)
        _print_ml_summary(results, flagged, stats, threshold, events_parsed)
        return flagged
    except Exception as e:
        # Guarded: the existing report must succeed regardless.
        import traceback
        print("[Possible_APTs] ML analysis skipped due to error: %s" % e)
        print(traceback.format_exc())
        return []
