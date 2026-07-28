"""
lib/config.py
=============

Central configuration for the APT-Hunter ML / correlation / MITRE / mitigation
extension. All tunable constants live here so nothing is hardcoded across
modules. Values can also be overridden at runtime (e.g. from CLI flags) by
importing this module and setting attributes, or via environment variables
where noted.

This module is intentionally dependency-free (stdlib only) so every other
module can import it safely.
"""

import os


def _env_float(name, default):
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# --- Machine learning -------------------------------------------------------
ML_THRESHOLD = _env_float("APTH_ML_THRESHOLD", 0.70)      # confidence cutoff (0..1)
ML_MODEL_PATH = os.environ.get("APTH_ML_MODEL", "lib/ml/models/rf_model.joblib")
RF_N_ESTIMATORS = _env_int("APTH_RF_ESTIMATORS", 200)
RF_RANDOM_STATE = 42

# --- Temporal correlation ---------------------------------------------------
CORRELATION_ENABLED = True
# Time window (seconds) within which two events are considered "correlated".
CORRELATION_WINDOW_SECONDS = _env_int("APTH_CORR_WINDOW", 300)   # 5 minutes
# Minimum failed logins before a following success is treated as suspicious.
FAILED_LOGIN_BURST = _env_int("APTH_FAILED_BURST", 5)

# Weights for combining the individual correlation signals into a single
# correlation_score (0..1 after normalisation by CORRELATION_NORM).
CORRELATION_WEIGHTS = {
    "corr_powershell_service": 3.0,
    "corr_ps_registry_defender": 4.0,
    "corr_office_powershell": 3.0,
    "corr_failed_then_success": 2.5,
    "corr_suspicious_chain": 2.0,
}
CORRELATION_NORM = 6.0

# --- Heuristic scorer (used when no trained model exists) --------------------
HEURISTIC_WEIGHTS = {
    "has_encodedcommand": 3.0,
    "suspicious_ps_command": 2.5,
    "suspicious_executable": 3.0,
    "office_spawns_powershell": 3.0,
    "defender_change": 2.5,
    "suspicious_ps_argument": 2.0,
    "parent_process_suspicious": 2.0,
    "service_installation": 1.5,
    "registry_modification": 1.0,
    "script_execution": 1.0,
    "is_powershell": 0.5,
    "domain_threat": 1.5,
    "severity_rank": 0.6,        # multiplied by rank (0..4)
    # correlation signals also feed the heuristic:
    "corr_powershell_service": 2.0,
    "corr_ps_registry_defender": 3.0,
    "corr_office_powershell": 2.0,
    "corr_failed_then_success": 1.5,
    "corr_suspicious_chain": 1.5,
}
HEURISTIC_NORM = 12.0

# --- Risk scoring (0..100) --------------------------------------------------
# Final risk = 100 * (w_ml*ml + w_sev*severity + w_corr*correlation), clipped.
RISK_WEIGHTS = {
    "ml": 0.5,           # ML/heuristic suspicion score (0..1)
    "severity": 0.3,     # normalised rule severity (0..1)
    "correlation": 0.2,  # correlation score (0..1)
}
RISK_BANDS = [(80, "Critical"), (60, "High"), (40, "Medium"), (0, "Low")]

# --- Report -----------------------------------------------------------------
POSSIBLE_APTS_SHEET = "Possible_APTs"
