"""
MLTrainer.py
============

Training-only module (kept separate from prediction). Fits a
RandomForestClassifier on a labeled dataset and persists it with joblib,
bundled with the feature-name list + feature version so the predictor can
validate compatibility.

Dataset format (flexible)
-------------------------
The CSV must contain a label column (default name: ``label``; 1 = APT/malicious,
0 = benign). Columns may be EITHER:
  * already-extracted features (the FEATURE_NAMES columns), OR
  * raw allresults-style event columns (Event ID, Original Event Log, ...),
    in which case FeatureExtractor is applied automatically.

Usage
-----
    from lib.ml.MLTrainer import train_model
    train_model("dataset.csv")

    # or CLI:
    python -m lib.ml.MLTrainer dataset.csv --out lib/ml/models/rf_model.joblib
"""

import os
import argparse

import pandas as pd

from lib import mlconfig as config
from lib.ml.FeatureExtractor import FEATURE_NAMES, FEATURE_VERSION, extract
from lib.ml.MLPredictor import save_model

DEFAULT_MODEL_PATH = config.ML_MODEL_PATH

# Severity values treated as "suspicious" when bootstrapping weak labels.
_BOOTSTRAP_POSITIVE = {"critical", "high"}


def _bootstrap_labels(df):
    """Weak labels from rule severity (Critical/High = 1). This is a BOOTSTRAP,
    NOT ground truth - clearly logged so results are never misrepresented."""
    if "Severity" not in df.columns:
        raise ValueError("--bootstrap needs a 'Severity' column to derive labels.")
    print("[MLTrainer] WARNING: bootstrapping weak labels from Severity "
          "(Critical/High=1). This is NOT ground truth; use a real labeled "
          "dataset for research-grade evaluation.")
    return df["Severity"].astype(str).str.lower().isin(_BOOTSTRAP_POSITIVE).astype(int)


def _prepare_xy(dataset_csv, label_col, bootstrap=False):
    df = pd.read_csv(dataset_csv)

    if bootstrap and label_col not in df.columns:
        y = _bootstrap_labels(df)
    elif label_col in df.columns:
        y = df[label_col]
    else:
        raise ValueError("Dataset must contain a '%s' label column (or use "
                         "--bootstrap). Found: %s" % (label_col, list(df.columns)))

    have_features = all(f in df.columns for f in FEATURE_NAMES)
    if have_features:
        X = df[FEATURE_NAMES].fillna(0)
    else:
        # Treat the rows as raw events and featurize them (adds correlation too).
        features_df, _ = extract(df)
        X = features_df
    return X, y


def train_model(dataset_csv, model_out=DEFAULT_MODEL_PATH, label_col="label",
                n_estimators=None, random_state=None, test_size=0.2,
                bootstrap=False):
    """Train and persist a RandomForest suspicion model. Returns model_out path."""
    try:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import classification_report
    except ImportError as e:
        raise ImportError("scikit-learn is required to train "
                          "(pip install scikit-learn joblib). Details: %s" % e)

    n_estimators = config.RF_N_ESTIMATORS if n_estimators is None else n_estimators
    random_state = config.RF_RANDOM_STATE if random_state is None else random_state

    X, y = _prepare_xy(dataset_csv, label_col, bootstrap=bootstrap)
    print("Training on %d samples, %d features (feature v%s)."
          % (len(X), X.shape[1], FEATURE_VERSION))

    stratify = y if y.nunique() > 1 and (y.value_counts().min() >= 2) else None
    if len(X) >= 10 and stratify is not None:
        X_tr, X_te, y_tr, y_te = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=stratify)
    else:
        X_tr, X_te, y_tr, y_te = X, X, y, y  # tiny dataset: no hold-out

    clf = RandomForestClassifier(n_estimators=n_estimators,
                                 random_state=random_state,
                                 class_weight="balanced")
    clf.fit(X_tr, y_tr)

    try:
        print("\nEvaluation on hold-out:\n",
              classification_report(y_te, clf.predict(X_te), zero_division=0))
    except Exception:
        pass

    save_model(clf, FEATURE_NAMES, model_out, feature_version=FEATURE_VERSION)
    print("Model saved to %s" % model_out)
    return model_out


def main():
    p = argparse.ArgumentParser(description="Train APT-Hunter ML suspicion model.")
    p.add_argument("dataset", help="Path to labeled training CSV")
    p.add_argument("--out", default=DEFAULT_MODEL_PATH, help="Output model path")
    p.add_argument("--label", default="label", help="Name of the label column")
    p.add_argument("--estimators", type=int, default=config.RF_N_ESTIMATORS)
    p.add_argument("--bootstrap", action="store_true",
                   help="derive weak labels from Severity (Critical/High=1) when "
                        "no label column exists (bootstrap only, not ground truth)")
    args = p.parse_args()
    train_model(args.dataset, model_out=args.out, label_col=args.label,
                n_estimators=args.estimators, bootstrap=args.bootstrap)


if __name__ == "__main__":
    main()
