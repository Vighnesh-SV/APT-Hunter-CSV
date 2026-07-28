"""
MitreMapper.py
==============

Offline mapping of a PredictionResult to MITRE ATT&CK tactic + technique.

Two-stage, deterministic, no network calls:
  1. If the matched rule name embeds a technique ID (APT-Hunter rule names often
     contain e.g. "[T1059] Command-Line Interface"), use it directly.
  2. Otherwise infer the most likely technique from the fired features
     (encoded PowerShell -> T1059.001, service install -> T1543.003, ...).

TECHNIQUES is a small, extensible lookup: technique_id -> (name, tactic).
Add rows as needed; unknown IDs still surface with a generic tactic.
"""

import re

# technique_id -> (technique_name, tactic)
TECHNIQUES = {
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.003": ("Windows Command Shell", "Execution"),
    "T1086": ("PowerShell (legacy)", "Execution"),
    "T1543": ("Create or Modify System Process", "Persistence"),
    "T1543.003": ("Windows Service", "Persistence"),
    "T1053": ("Scheduled Task/Job", "Execution"),
    "T1053.005": ("Scheduled Task", "Execution"),
    "T1112": ("Modify Registry", "Defense Evasion"),
    "T1562": ("Impair Defenses", "Defense Evasion"),
    "T1562.001": ("Disable or Modify Tools", "Defense Evasion"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1003.006": ("DCSync", "Credential Access"),
    "T1204": ("User Execution", "Execution"),
    "T1566": ("Phishing", "Initial Access"),
    "T1218": ("System Binary Proxy Execution", "Defense Evasion"),
    "T1218.010": ("Regsvr32", "Defense Evasion"),
    "T1218.011": ("Rundll32", "Defense Evasion"),
    "T1047": ("Windows Management Instrumentation", "Execution"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1136": ("Create Account", "Persistence"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    # Deprecated IDs still embedded in some APT-Hunter rule names (mapped to
    # their modern equivalents' tactic for usable output):
    "T1117": ("Regsvr32 (deprecated -> T1218.010)", "Defense Evasion"),
    "T1085": ("Rundll32 (deprecated -> T1218.011)", "Defense Evasion"),
    "T1035": ("Service Execution (deprecated -> T1569.002)", "Execution"),
    "T1028": ("Windows Remote Management (deprecated -> T1021.006)", "Lateral Movement"),
    "T1036": ("Masquerading", "Defense Evasion"),
    "T1546": ("Event Triggered Execution", "Persistence"),
    "T0000": ("APT-Hunter custom rule", "Uncategorized"),
}

_TID_RX = re.compile(r'\bT\d{4}(?:\.\d{3})?\b', re.IGNORECASE)

# feature name -> technique_id (used when the rule name has no explicit T-ID)
_FEATURE_TO_TECHNIQUE = [
    ("corr_ps_registry_defender", "T1562.001"),
    ("corr_office_powershell", "T1566"),
    ("corr_failed_then_success", "T1110"),
    ("corr_powershell_service", "T1543.003"),
    ("has_encodedcommand", "T1059.001"),
    ("suspicious_ps_command", "T1059.001"),
    ("suspicious_ps_argument", "T1059.001"),
    ("is_powershell", "T1059.001"),
    ("defender_change", "T1562.001"),
    ("service_installation", "T1543.003"),
    ("registry_modification", "T1112"),
    ("eid_log_cleared_1102", "T1070.001"),
    ("eid_user_created_4720", "T1136"),
    ("eid_scheduled_task_4698", "T1053.005"),
    ("is_failed_logon", "T1110"),
    ("suspicious_executable", "T1059.003"),
    ("script_execution", "T1059"),
]


def _lookup(tid):
    tid = tid.upper()
    if tid in TECHNIQUES:
        return tid, TECHNIQUES[tid]
    base = tid.split(".")[0]
    if base in TECHNIQUES:
        return base, TECHNIQUES[base]
    return tid, ("Unknown Technique", "Unknown")


def map_prediction(result):
    """Populate mitre_tactic / mitre_technique / mitre_techniques on a
    PredictionResult (mutates and returns it)."""
    ids = []

    # 1. explicit technique IDs embedded in the matched rule name
    for m in _TID_RX.findall(str(result.matched_rule or "")):
        ids.append(m.upper())

    # 2. infer from fired features if none embedded
    if not ids:
        feats = result.features or {}
        for fname, tid in _FEATURE_TO_TECHNIQUE:
            if feats.get(fname):
                ids.append(tid)

    if not ids:
        result.mitre_tactic = ""
        result.mitre_technique = ""
        result.mitre_techniques = ""
        return result

    # de-duplicate preserving order
    seen, ordered = set(), []
    for t in ids:
        if t not in seen:
            seen.add(t)
            ordered.append(t)

    primary_id, (pname, ptactic) = _lookup(ordered[0])
    result.mitre_technique = "%s - %s" % (primary_id, pname)
    result.mitre_tactic = ptactic
    result.mitre_techniques = ", ".join(ordered)
    return result
