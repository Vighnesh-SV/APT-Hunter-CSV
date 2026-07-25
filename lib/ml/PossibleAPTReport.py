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

DEFAULT_THRESHOLD = 0.70
DEFAULT_MODEL_PATH = "lib/ml/models/rf_model.joblib"
SHEET_NAME = "Possible_APTs"

# Column order for the worksheet. Mitigation/MITRE/Risk are reserved (blank) for
# future phases, as specified.
REPORT_COLUMNS = [
    "Timestamp", "Computer", "User", "EventID", "Confidence", "Prediction",
    "Suspicion Score", "Reason", "Matched Existing Rule", "Related Event IDs",
    "MITRE Techniques", "Mitigation", "Risk Score",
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
            "Confidence": r.confidence,
            "Prediction": r.prediction,
            "Suspicion Score": r.suspicion_score,
            "Reason": r.reason,
            "Matched Existing Rule": r.matched_existing_rule,
            "Related Event IDs": r.related_event_ids,
            "MITRE Techniques": r.mitre_techniques,   # empty in Phase 1
            "Mitigation": r.mitigation,               # empty in Phase 1
            "Risk Score": r.risk_score,               # empty in Phase 1
        })
    return pd.DataFrame(rows, columns=REPORT_COLUMNS)


def analyze(allresults, model_path=DEFAULT_MODEL_PATH, threshold=DEFAULT_THRESHOLD):
    """Run feature extraction + prediction. Returns (all_results, flagged_results).

    Reusable by future modules (MITRE/mitigation/risk) without touching the
    worksheet code.
    """
    from lib.ml.FeatureExtractor import extract
    from lib.ml.MLPredictor import predict

    features_df, meta_df = extract(allresults)
    results = predict(features_df, meta_df, model_path=model_path, threshold=threshold)
    flagged = [r for r in results
               if r.prediction == "Possible APT" and r.confidence >= threshold * 100.0]
    return results, flagged


def add_possible_apts_sheet(writer, allresults, threshold=DEFAULT_THRESHOLD,
                            model_path=DEFAULT_MODEL_PATH, sheet_name=SHEET_NAME):
    """Write the Possible_APTs sheet into an open ExcelWriter. Never raises.

    Returns the list of flagged PredictionResult (possibly empty) for optional
    downstream use; returns [] on any error.
    """
    try:
        if allresults is None or len(allresults) == 0:
            results_to_dataframe([]).to_excel(writer, sheet_name=sheet_name, index=False)
            print("[Possible_APTs] No events to score; wrote empty sheet.")
            return []

        results, flagged = analyze(allresults, model_path=model_path, threshold=threshold)
        df = results_to_dataframe(flagged)
        df.to_excel(writer, sheet_name=sheet_name, index=False)

        scorer = results[0].scorer if results else "n/a"
        print("[Possible_APTs] Scored %d events (%s); %d exceeded %.0f%% confidence."
              % (len(results), scorer, len(flagged), threshold * 100.0))
        return flagged
    except Exception as e:
        # Guarded: the existing report must succeed regardless.
        print("[Possible_APTs] ML analysis skipped due to error: %s" % e)
        return []
