"""
FeatureExtractor.py
===================

Turns APT-Hunter's unified detection table (`allresults`) into a numeric
feature matrix for the ML layer.

Design goals
------------
* **Isolated**: depends only on pandas + stdlib. It can optionally reuse
  indicator lists from ``lib.CSVDetection`` (single source of truth), but
  falls back to local copies so it also works standalone.
* **Extensible**: features are declared in ``FEATURE_REGISTRY`` as
  ``(name, function)`` pairs. Add a feature = add one function + one entry.
  The registry order defines the canonical feature vector shared by the
  trainer and the predictor.

Public API
----------
    extract(events_df) -> (features_df, meta_df)

``features_df`` : numeric DataFrame (columns == FEATURE_NAMES), one row/event.
``meta_df``     : passthrough context used by the report / future modules
                  (timestamp, computer, user, event_id, matched rule, etc.).
"""

import re
import pandas as pd

from lib.correlation.CorrelationEngine import correlate, CORRELATION_FEATURES

FEATURE_VERSION = "2.0"   # v2: adds categorical event-ID buckets + correlation features

# --- Reuse APT-Hunter's indicator vocabulary when available -----------------
# Justified reuse: these lists ARE the engine's definition of "suspicious";
# duplicating them would risk drift. Fall back to compact local copies so the
# ML package remains importable on its own.
try:  # pragma: no cover - reuse path
    from lib.CSVDetection import (
        Suspicious_executables as _SUSP_EXE,
        Suspicious_powershell_commands as _SUSP_PS,
        Suspicious_powershell_Arguments as _SUSP_PS_ARGS,
    )
except Exception:  # standalone fallback
    _SUSP_EXE = ['nc.exe', 'nmap.exe', 'psexec.exe', 'plink.exe', 'mimikatz',
                 'procdump.exe', 'rubeus', 'sharphound', 'cobalt']
    _SUSP_PS = ['Invoke-Expression', 'iex', 'DownloadString', 'DownloadFile',
                'Invoke-Mimikatz', 'EncodedCommand', 'Net.WebClient',
                'Invoke-Shellcode', 'FromBase64String']
    _SUSP_PS_ARGS = ['-enc', '-EncodedCommand', '-w hidden', '-nop',
                     '-ExecutionPolicy bypass', '-Exec bypass']

# --- Regex helpers (lightweight, compiled once) -----------------------------
_ACCOUNT_NAME_RX = re.compile(r'Account Name:\s*(.*)', re.IGNORECASE)
_ENCODED_RX = re.compile(r'(-enc\b|-encodedcommand|frombase64string|'
                         r'[A-Za-z0-9+/]{40,}={0,2})', re.IGNORECASE)
_OFFICE_PARENTS = ('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe',
                   'mspub.exe', 'visio.exe')
_SCRIPT_HOSTS = ('.ps1', '.vbs', '.js', '.bat', '.cmd', '.hta', '.wsf',
                 'cscript', 'wscript', 'mshta')
_SUSP_PARENT_DIRS = ('\\temp\\', '\\tmp\\', '\\appdata\\', '\\programdata\\',
                     '\\downloads\\', '\\public\\')

_SEVERITY_RANK = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}

# Event ID groupings
_SERVICE_INSTALL_IDS = {'7045', '4697', '601'}
_REGISTRY_IDS = {'12', '13', '14'}          # Sysmon registry events
_FAILED_LOGON_IDS = {'4625', '529', '4771'}
_PROCESS_CREATE_IDS = {'4688', '1'}          # 4688 security / Sysmon 1
_NETWORK_IDS = {'3', '5156', '5158'}         # Sysmon 3 / WFP


# --- Row-context helpers ----------------------------------------------------
def _to_int(value, default=0):
    try:
        return int(float(str(value).strip()))
    except (ValueError, TypeError):
        return default


def _row_text(row):
    """Concatenated, lower-cased searchable text for a row."""
    parts = [str(row.get('Original Event Log', '') or ''),
             str(row.get('Event Description', '') or ''),
             str(row.get('message', '') or ''),
             str(row.get('Channel', '') or '')]
    return " ".join(parts).lower()


def _extract_user(row):
    m = _ACCOUNT_NAME_RX.findall(str(row.get('Original Event Log', '') or ''))
    for cand in m:
        c = cand.strip()
        if c and c != '-' and not c.endswith('$'):
            return c
    return ""


# --- Feature functions ------------------------------------------------------
# Each takes (row: dict-like, text: str, ctx: dict) and returns a number.
def _f_event_id(row, text, ctx):            return _to_int(row.get('Event ID'))
def _f_severity_rank(row, text, ctx):       return _SEVERITY_RANK.get(str(row.get('Severity', '')).strip().lower(), 0)
def _f_domain_threat(row, text, ctx):       return int(str(row.get('Detection Domain', '')).strip().lower() == 'threat')
def _f_is_powershell(row, text, ctx):       return int('powershell' in text)
def _f_has_encodedcommand(row, text, ctx):  return int(bool(_ENCODED_RX.search(text)))
def _f_service_install(row, text, ctx):     return int(str(_to_int(row.get('Event ID'))) in _SERVICE_INSTALL_IDS or 'service was installed' in text)
def _f_registry_mod(row, text, ctx):        return int(str(_to_int(row.get('Event ID'))) in _REGISTRY_IDS or 'registry' in text)
def _f_defender_change(row, text, ctx):     return int('defender' in text and ('disabled' in text or 'configuration changed' in text or 'real-time' in text))
def _f_script_execution(row, text, ctx):    return int(any(s in text for s in _SCRIPT_HOSTS))
def _f_office_spawns_ps(row, text, ctx):    return int(any(p in text for p in _OFFICE_PARENTS) and 'powershell' in text)
def _f_parent_suspicious(row, text, ctx):   return int(any(d in text for d in _SUSP_PARENT_DIRS))
def _f_susp_executable(row, text, ctx):     return int(any(e.strip().lower() in text for e in _SUSP_EXE if e.strip()))
def _f_susp_ps_command(row, text, ctx):     return int(any(c.strip().lower() in text for c in _SUSP_PS if c.strip()))
def _f_susp_ps_argument(row, text, ctx):    return int(any(a.strip().lower() in text for a in _SUSP_PS_ARGS if a.strip()))
def _f_is_failed_logon(row, text, ctx):     return int(str(_to_int(row.get('Event ID'))) in _FAILED_LOGON_IDS)
def _f_is_process_create(row, text, ctx):   return int(str(_to_int(row.get('Event ID'))) in _PROCESS_CREATE_IDS)
def _f_is_network(row, text, ctx):          return int(str(_to_int(row.get('Event ID'))) in _NETWORK_IDS)

# Categorical event-ID buckets (booleans). Using indicator columns instead of a
# raw ordinal event_id is more meaningful for the classifier (event IDs are
# categorical, not numeric magnitudes).
_EVENTID_CATEGORIES = {
    "eid_process_create_4688": {"4688"},
    "eid_sysmon_process_1": {"1"},
    "eid_sysmon_network_3": {"3"},
    "eid_ps_scriptblock_4104": {"4104"},
    "eid_ps_module_4103": {"4103"},
    "eid_service_install_7045": {"7045"},
    "eid_logon_success_4624": {"4624"},
    "eid_logon_failed_4625": {"4625"},
    "eid_log_cleared_1102": {"1102", "517"},
    "eid_user_created_4720": {"4720"},
    "eid_scheduled_task_4698": {"4698", "4702"},
    "eid_registry_sysmon_13": {"12", "13", "14"},
}


def _make_eid_category(id_set):
    def _fn(row, text, ctx):
        return int(str(_to_int(row.get('Event ID'))) in id_set)
    return _fn
# Host-level aggregate counts (computed once in ctx, keyed by Computer Name)
def _f_failed_login_count(row, text, ctx):  return ctx['failed'].get(row.get('Computer Name', ''), 0)
def _f_process_create_count(row, text, ctx):return ctx['proc'].get(row.get('Computer Name', ''), 0)
def _f_network_count(row, text, ctx):       return ctx['net'].get(row.get('Computer Name', ''), 0)


# Registry: order here == canonical feature-vector order.
FEATURE_REGISTRY = [
    ("event_id", _f_event_id),
    ("severity_rank", _f_severity_rank),
    ("domain_threat", _f_domain_threat),
    ("is_powershell", _f_is_powershell),
    ("has_encodedcommand", _f_has_encodedcommand),
    ("service_installation", _f_service_install),
    ("registry_modification", _f_registry_mod),
    ("defender_change", _f_defender_change),
    ("script_execution", _f_script_execution),
    ("office_spawns_powershell", _f_office_spawns_ps),
    ("parent_process_suspicious", _f_parent_suspicious),
    ("suspicious_executable", _f_susp_executable),
    ("suspicious_ps_command", _f_susp_ps_command),
    ("suspicious_ps_argument", _f_susp_ps_argument),
    ("is_failed_logon", _f_is_failed_logon),
    ("is_process_creation", _f_is_process_create),
    ("is_network_connection", _f_is_network),
    ("failed_login_count", _f_failed_login_count),
    ("process_creation_count", _f_process_create_count),
    ("network_connection_count", _f_network_count),
]

# Append categorical event-ID indicator features to the registry.
for _cat_name, _cat_ids in _EVENTID_CATEGORIES.items():
    FEATURE_REGISTRY.append((_cat_name, _make_eid_category(_cat_ids)))

# Canonical feature vector = per-event registry features + correlation features.
# Correlation features are appended by extract() after the per-row loop.
BASE_FEATURE_NAMES = [name for name, _ in FEATURE_REGISTRY]
FEATURE_NAMES = BASE_FEATURE_NAMES + list(CORRELATION_FEATURES)

# Human-readable reasons for the boolean indicator features (used in reports).
FEATURE_REASONS = {
    "has_encodedcommand": "encoded/base64 command",
    "service_installation": "service installation",
    "registry_modification": "registry modification",
    "defender_change": "Defender configuration change",
    "script_execution": "script execution",
    "office_spawns_powershell": "Office application spawning PowerShell",
    "parent_process_suspicious": "process from suspicious location",
    "suspicious_executable": "known suspicious executable",
    "suspicious_ps_command": "suspicious PowerShell command",
    "suspicious_ps_argument": "suspicious PowerShell argument",
    "is_powershell": "PowerShell activity",
    "domain_threat": "matched a Threat-domain rule",
    # correlation signals
    "corr_powershell_service": "PowerShell followed by service installation",
    "corr_ps_registry_defender": "PowerShell -> registry change -> Defender tampering",
    "corr_office_powershell": "Office application spawning PowerShell",
    "corr_failed_then_success": "burst of failed logins followed by success",
    "corr_suspicious_chain": "chained suspicious process execution",
}


def _build_context(df):
    """Precompute host-level aggregate counts once."""
    def counts_for(id_set):
        mask = df['Event ID'].map(lambda v: str(_to_int(v)) in id_set)
        return df[mask].groupby('Computer Name').size().to_dict()
    return {
        'failed': counts_for(_FAILED_LOGON_IDS),
        'proc': counts_for(_PROCESS_CREATE_IDS),
        'net': counts_for(_NETWORK_IDS),
    }


def _related_event_ids(df):
    """Map each computer -> sorted distinct EventIDs seen on it (correlation seed)."""
    out = {}
    for comp, grp in df.groupby('Computer Name'):
        ids = sorted({str(_to_int(v)) for v in grp['Event ID'] if _to_int(v) != 0})
        out[comp] = ", ".join(ids)
    return out


def extract(events_df):
    """Extract (features_df, meta_df) from an allresults-style DataFrame.

    Missing columns are tolerated (filled with defaults), so the extractor is
    robust to schema variations and to standalone use.
    """
    df = events_df.copy()
    expected = ['Event ID', 'Original Event Log', 'Event Description', 'message',
                'Severity', 'Detection Domain', 'Computer Name', 'Channel',
                'datetime', 'timestamp']
    for col in expected:
        if col not in df.columns:
            df[col] = ""
    # Normalize NaN -> "" so string/grouping logic (Computer Name, user, related
    # event IDs) behaves; numeric coercion (_to_int) still handles "" as 0.
    df = df.where(df.notna(), "").reset_index(drop=True)

    ctx = _build_context(df)
    related = _related_event_ids(df)

    feat_rows, meta_rows = [], []
    for _, row in df.iterrows():
        text = _row_text(row)
        feat_rows.append({name: fn(row, text, ctx) for name, fn in FEATURE_REGISTRY})
        meta_rows.append({
            'timestamp': row.get('datetime', '') or row.get('timestamp', ''),
            'computer': row.get('Computer Name', ''),
            'user': _extract_user(row),
            'event_id': _to_int(row.get('Event ID')),
            'matched_rule': row.get('message', ''),
            'matched_existing_rule': 'Yes',   # every allresults row matched a rule
            'related_event_ids': related.get(row.get('Computer Name', ''), ''),
            'severity': row.get('Severity', ''),
        })

    base_df = pd.DataFrame(feat_rows, columns=BASE_FEATURE_NAMES).fillna(0)
    meta_df = pd.DataFrame(meta_rows)

    # Temporal correlation features (lightweight, host/time based).
    corr_df, corr_meta = correlate(df)
    corr_df = corr_df.reset_index(drop=True)
    meta_df['correlated_events'] = corr_meta['correlated_events'].values

    features_df = pd.concat([base_df.reset_index(drop=True), corr_df], axis=1)
    features_df = features_df.reindex(columns=FEATURE_NAMES, fill_value=0).fillna(0)
    return features_df, meta_df
