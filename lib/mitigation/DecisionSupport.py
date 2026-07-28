"""
DecisionSupport.py
==================

Analyst Decision Support layer. This is NOT an EDR and performs NO automated
system changes. For each Possible_APT it produces human-oriented guidance:

  * Issue Detected
  * Reason it is suspicious / why it resembles an APT
  * Suggested Investigation steps
  * Suggested MANUAL Mitigation (recommendation only)
  * Risk Score (0..100) + band

All suggestions are advisory. The analyst decides and acts.
"""

from lib import mlconfig as config

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# Ordered by priority. Each signal (a feature flag on the PredictionResult)
# yields an issue label, why-APT rationale, investigation and manual mitigation.
_PLAYBOOK = [
    ("corr_ps_registry_defender", {
        "issue": "Possible Defense Evasion Chain",
        "why": "PowerShell modified the registry and then altered Defender configuration within a short window - a classic APT defense-evasion sequence.",
        "investigate": "Review the PowerShell transcript and script block logs; inspect the changed registry keys; confirm whether Defender settings were disabled.",
        "mitigate": "Re-enable Defender real-time protection; revert unauthorized registry changes; run a Defender Offline Scan; isolate the host if tampering is confirmed.",
    }),
    ("corr_powershell_service", {
        "issue": "Possible PowerShell-Driven Persistence",
        "why": "PowerShell execution was followed by a new service installation within minutes, a common APT persistence pattern.",
        "investigate": "Review the PowerShell transcript; verify the new service binary path and signature; inspect the parent process.",
        "mitigate": "Disable the unauthorized service; quarantine the service binary; reset affected credentials if compromise is confirmed.",
    }),
    ("corr_office_powershell", {
        "issue": "Possible Malicious Document Execution",
        "why": "An Office application spawned PowerShell, typical of phishing/macro-based initial access.",
        "investigate": "Identify the source document and delivery vector (email/attachment); review the PowerShell command; check for downloaded payloads.",
        "mitigate": "Block the sending address; remove the malicious document; scan the host; consider disabling Office macros via policy.",
    }),
    ("corr_failed_then_success", {
        "issue": "Possible Successful Brute Force",
        "why": "A burst of failed logins was followed by a successful login for the same account/host - consistent with password guessing or spraying.",
        "investigate": "Confirm the source IP/workstation; verify whether the successful login is expected; review other activity from that account.",
        "mitigate": "Reset the account password; enable/enforce MFA; block the source IP; review account privileges.",
    }),
    ("has_encodedcommand", {
        "issue": "Possible PowerShell Abuse",
        "why": "PowerShell executed an encoded/base64 command, frequently used to obfuscate malicious payloads.",
        "investigate": "Decode the encoded command; review the PowerShell transcript; inspect the parent process and network connections.",
        "mitigate": "Terminate the process if malicious; block associated indicators; run a Defender Offline Scan.",
    }),
    ("suspicious_executable", {
        "issue": "Known Offensive Tool Detected",
        "why": "The command line references a known offensive-security tool (e.g. Mimikatz, PsExec), common in APT intrusions.",
        "investigate": "Confirm the binary on disk; determine how it was delivered; review credential-access activity.",
        "mitigate": "Quarantine the binary; reset potentially exposed credentials; hunt for lateral movement.",
    }),
    ("corr_suspicious_chain", {
        "issue": "Suspicious Process Chain",
        "why": "Multiple suspicious processes executed in sequence on the host, suggesting hands-on-keyboard activity.",
        "investigate": "Reconstruct the process tree; review parent/child relationships and command lines.",
        "mitigate": "Isolate the host; collect volatile data; scope the intrusion before remediation.",
    }),
    ("defender_change", {
        "issue": "Defender Tampering",
        "why": "Windows Defender configuration was disabled or altered - a defense-evasion technique.",
        "investigate": "Identify who/what changed the setting; review preceding process activity.",
        "mitigate": "Re-enable Defender protections; run a full scan; investigate the initiating process.",
    }),
    ("service_installation", {
        "issue": "Suspicious Service Installation",
        "why": "A new service was installed, a frequent APT persistence mechanism.",
        "investigate": "Verify the service binary path and signature; check whether the service is authorized.",
        "mitigate": "Disable/remove the unauthorized service; quarantine the binary.",
    }),
    ("eid_log_cleared_1102", {
        "issue": "Audit Log Cleared",
        "why": "The security event log was cleared, a defense-evasion / anti-forensics action.",
        "investigate": "Determine who cleared the log and when; correlate with other activity around that time.",
        "mitigate": "Preserve remaining logs; forward logs to a SIEM; investigate the initiating account.",
    }),
    ("eid_user_created_4720", {
        "issue": "New Account Created",
        "why": "A new user account was created, which APTs use for persistence.",
        "investigate": "Verify whether the account creation is authorized; review group memberships granted.",
        "mitigate": "Disable the account if unauthorized; review privileged group membership.",
    }),
    ("suspicious_ps_command", {
        "issue": "Suspicious PowerShell Command",
        "why": "The PowerShell command matches known offensive cmdlets/patterns.",
        "investigate": "Review the full command and transcript; inspect parent process and network activity.",
        "mitigate": "Terminate if malicious; block indicators; scan the host.",
    }),
]

_FALLBACK = {
    "issue": "Suspicious Activity",
    "why": "The event matched an APT-Hunter rule and scored above the suspicion threshold.",
    "investigate": "Review the original event log and surrounding activity on the host.",
    "mitigate": "Validate whether the activity is expected; investigate the initiating account/process.",
}


def compute_risk(result):
    """Risk score 0..100 = weighted blend of ML score, severity, correlation."""
    w = config.RISK_WEIGHTS
    sev = _SEVERITY_RANK.get(str(result.severity).strip().lower(), 0) / 4.0
    ml = float(result.suspicion_score or 0.0)
    corr = float(result.correlation_score or 0.0)
    raw = w["ml"] * ml + w["severity"] * sev + w["correlation"] * corr
    score = round(max(0.0, min(1.0, raw)) * 100.0, 1)
    band = next(name for thr, name in config.RISK_BANDS if score >= thr)
    return score, band


def enrich(result):
    """Populate issue/why_apt/investigation/mitigation/risk on a PredictionResult
    (mutates and returns it). Recommendation-only; performs no actions."""
    feats = result.features or {}
    matched = [entry for sig, entry in _PLAYBOOK if feats.get(sig)]

    primary = matched[0] if matched else _FALLBACK
    result.issue = primary["issue"]
    result.why_apt = primary["why"]

    # aggregate up to 3 distinct investigation / mitigation recommendations
    inv, mit, seen_i, seen_m = [], [], set(), set()
    for entry in (matched or [_FALLBACK])[:3]:
        if entry["investigate"] not in seen_i:
            inv.append(entry["investigate"]); seen_i.add(entry["investigate"])
        if entry["mitigate"] not in seen_m:
            mit.append(entry["mitigate"]); seen_m.add(entry["mitigate"])

    result.suggested_investigation = " ".join(inv)
    result.suggested_mitigation = " ".join(mit)
    result.mitigation = result.suggested_mitigation   # backward-compat alias

    result.risk_score, result.risk_band = compute_risk(result)
    result.notes = "Advisory only - no automated action taken. Scorer: %s." % result.scorer
    return result
