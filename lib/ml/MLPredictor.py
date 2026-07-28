"""
MLPredictor.py
==============

Prediction-only module. Given a feature matrix (from FeatureExtractor) it
produces one PredictionResult per event.

Two scoring paths, same output schema:
  1. **Trained model** (RandomForest via joblib) when a model file exists.
  2. **Heuristic fallback** (weighted indicator score) when no model is
     available yet - so `--ml` is useful before the labeled dataset arrives.
     The heuristic needs NO third-party ML dependency.

PredictionResult is intentionally richer than the Phase-1 report so future
modules (MITRE mapping, mitigation, risk scoring, correlation) can consume it
unchanged: they only read fields, never modify this module.
"""

from dataclasses import dataclass, field, asdict

from lib import mlconfig as config
from lib.ml.FeatureExtractor import FEATURE_NAMES, FEATURE_REASONS

# Heuristic weights come from lib/config (no hardcoded constants).
_HEURISTIC_WEIGHTS = config.HEURISTIC_WEIGHTS
_HEURISTIC_NORM = config.HEURISTIC_NORM


@dataclass
class PredictionResult:
    # --- core Phase-1 fields ---
    timestamp: str = ""
    computer: str = ""
    user: str = ""
    event_id: int = 0
    confidence: float = 0.0            # 0..100
    prediction: str = "Likely Benign"  # or "Possible APT"
    suspicion_score: float = 0.0       # 0..1
    reason: str = ""
    matched_existing_rule: str = "Yes"
    related_event_ids: str = ""
    matched_rule: str = ""
    severity: str = ""
    scorer: str = "heuristic"          # "model" or "heuristic"
    correlation_score: float = 0.0     # 0..1 from CorrelationEngine
    correlated_events: str = ""         # human-readable correlated sequence(s)
    # --- populated by later pipeline stages (MITRE / mitigation / risk) ---
    issue: str = ""                    # short "Issue Detected" label
    why_apt: str = ""                  # why the activity resembles an APT
    mitre_tactic: str = ""
    mitre_technique: str = ""          # "Txxxx - Name"
    mitre_techniques: str = ""         # all technique IDs (comma sep)
    risk_score: float = 0.0            # 0..100
    risk_band: str = ""                # Critical/High/Medium/Low
    suggested_investigation: str = ""
    suggested_mitigation: str = ""     # manual recommendation only
    mitigation: str = ""               # alias kept for backward-compat
    notes: str = ""
    features: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


# --- model persistence ------------------------------------------------------
def save_model(model, feature_names, model_path, feature_version="2.0"):
    """Persist a trained model bundle (model + feature list + version)."""
    import os
    import joblib
    os.makedirs(os.path.dirname(model_path) or ".", exist_ok=True)
    joblib.dump({"model": model, "feature_names": feature_names,
                 "feature_version": feature_version}, model_path)
    return model_path


def load_model(model_path):
    """Return (model, feature_names) or None if unavailable.

    Never raises: missing file or missing scikit-learn/joblib -> None, so the
    caller cleanly falls back to the heuristic scorer.
    """
    import os
    if not model_path or not os.path.exists(model_path):
        return None
    try:
        import joblib
        bundle = joblib.load(model_path)
    except Exception as e:
        print("[MLPredictor] Could not load model (%s); using heuristic." % e)
        return None
    model = bundle.get("model") if isinstance(bundle, dict) else bundle
    feats = bundle.get("feature_names", FEATURE_NAMES) if isinstance(bundle, dict) else FEATURE_NAMES
    return model, feats


def _positive_class_index(model):
    """Index of the 'suspicious/APT' class in predict_proba output."""
    classes = list(getattr(model, "classes_", [0, 1]))
    for positive in (1, "1", "Possible APT", "APT", "malicious", "malware", True):
        if positive in classes:
            return classes.index(positive)
    return len(classes) - 1  # fall back to last class


def _reason_from_features(feat_row, importances=None, top_n=3):
    """Human-readable reason: the fired indicators that drove the score."""
    fired = []
    for name in FEATURE_NAMES:
        val = feat_row.get(name, 0)
        if name in FEATURE_REASONS and val:
            weight = importances.get(name, 1.0) if importances else 1.0
            fired.append((weight * float(val), FEATURE_REASONS[name]))
    if not fired:
        return "No strong indicators; low-signal event"
    fired.sort(reverse=True)
    return "; ".join(label for _, label in fired[:top_n])


def _heuristic_score(feat_row):
    total = 0.0
    for name, w in _HEURISTIC_WEIGHTS.items():
        total += w * float(feat_row.get(name, 0))
    score = total / _HEURISTIC_NORM
    return max(0.0, min(1.0, score))


# --- main entry point -------------------------------------------------------
def predict(features_df, meta_df, model_path=None, threshold=0.70):
    """Score every row; return a list[PredictionResult] (all events, unfiltered).

    Filtering by threshold/confidence is the report's responsibility so other
    consumers can use the full scored set.
    """
    loaded = load_model(model_path)
    results = []

    if loaded is not None:
        model, feat_names = loaded
        X = features_df.reindex(columns=feat_names, fill_value=0)
        try:
            proba = model.predict_proba(X)[:, _positive_class_index(model)]
        except Exception as e:
            print("[MLPredictor] predict_proba failed (%s); using heuristic." % e)
            loaded = None
        else:
            importances = None
            if hasattr(model, "feature_importances_"):
                importances = dict(zip(feat_names, model.feature_importances_))
            for i in range(len(features_df)):
                results.append(_make_result(
                    features_df.iloc[i].to_dict(), meta_df.iloc[i].to_dict(),
                    float(proba[i]), threshold, "model", importances))
            return results

    # Heuristic fallback
    for i in range(len(features_df)):
        frow = features_df.iloc[i].to_dict()
        results.append(_make_result(
            frow, meta_df.iloc[i].to_dict(),
            _heuristic_score(frow), threshold, "heuristic", None))
    return results


def _make_result(feat_row, meta_row, score, threshold, scorer, importances):
    label = "Possible APT" if score >= threshold else "Likely Benign"
    return PredictionResult(
        timestamp=str(meta_row.get('timestamp', '')),
        computer=str(meta_row.get('computer', '')),
        user=str(meta_row.get('user', '')),
        event_id=int(meta_row.get('event_id', 0) or 0),
        confidence=round(score * 100.0, 2),
        prediction=label,
        suspicion_score=round(score, 4),
        reason=_reason_from_features(feat_row, importances),
        matched_existing_rule=str(meta_row.get('matched_existing_rule', 'Yes')),
        related_event_ids=str(meta_row.get('related_event_ids', '')),
        matched_rule=str(meta_row.get('matched_rule', '')),
        severity=str(meta_row.get('severity', '')),
        scorer=scorer,
        correlation_score=float(feat_row.get('correlation_score', 0.0) or 0.0),
        correlated_events=str(meta_row.get('correlated_events', '')),
        features={k: (int(v) if float(v).is_integer() else float(v))
                  for k, v in feat_row.items()},
    )
