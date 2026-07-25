"""
APT-Hunter ML Suspicion Analyzer (Phase 1)
==========================================

An optional, isolated post-processing layer that scores APT-Hunter's
rule-engine output with a RandomForest classifier (or a heuristic fallback
when no trained model exists yet) and writes a `Possible_APTs` worksheet.

It does NOT modify or replace the rule engine. It consumes the unified
detection table (`allresults`) that the engine already produces.

Public surface:
    FeatureExtractor.extract(events_df) -> (features_df, meta_df)
    MLTrainer.train_model(dataset_csv, model_out=...)
    MLPredictor.predict(features_df, meta_df, ...) -> list[PredictionResult]
    PossibleAPTReport.add_possible_apts_sheet(writer, allresults, ...)
"""

FEATURE_VERSION = "1.0"
DEFAULT_MODEL_PATH = "lib/ml/models/rf_model.joblib"
DEFAULT_THRESHOLD = 0.70
