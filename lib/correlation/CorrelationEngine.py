"""
CorrelationEngine.py
====================

Lightweight temporal correlation over APT-Hunter's detection output
(`allresults`). It identifies short attack-like sequences that unfold on the
same host within a configurable time window and emits, per event:

  * boolean correlation features (consumed by FeatureExtractor / the model)
  * a human-readable "correlated_events" description (for the report)

Sequences detected (all configurable via lib/config):
  1. PowerShell  -> Service install
  2. PowerShell  -> Registry modification -> Defender config change
  3. Office app  -> PowerShell
  4. Multiple failed logins -> successful login
  5. Suspicious process chain (suspicious proc -> suspicious proc)

Pure pandas + stdlib. No ML, no deep learning, no external services. Marks the
*culminating* event of each sequence so a single row carries the signal.
"""

import re
import bisect

import pandas as pd

from lib import mlconfig as config

CORRELATION_FEATURES = [
    "corr_powershell_service",
    "corr_ps_registry_defender",
    "corr_office_powershell",
    "corr_failed_then_success",
    "corr_suspicious_chain",
    "correlation_score",
]

_ACCOUNT_RX = re.compile(r'Account Name:\s*(.*)', re.IGNORECASE)
_OFFICE = ('winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe',
           'mspub.exe', 'visio.exe')
_SUSP_HINTS = ('mimikatz', 'psexec', 'cobalt', 'rubeus', 'sharphound',
               'procdump', '/add', 'sekurlsa', 'lsass')


def _to_int(v, d=0):
    try:
        return int(float(str(v).strip()))
    except (ValueError, TypeError):
        return d


def _text(row):
    return " ".join([str(row.get('Original Event Log', '') or ''),
                     str(row.get('Event Description', '') or ''),
                     str(row.get('message', '') or ''),
                     str(row.get('Channel', '') or '')]).lower()


def _user(row):
    for c in _ACCOUNT_RX.findall(str(row.get('Original Event Log', '') or '')):
        c = c.strip()
        if c and c != '-' and not c.endswith('$'):
            return c.lower()
    return ""


def _classify(row, text):
    eid = _to_int(row.get('Event ID'))
    threat = str(row.get('Detection Domain', '')).strip().lower() == 'threat'
    return {
        'ps': 'powershell' in text,
        'service': eid in (7045, 4697, 601) or 'service was installed' in text,
        'registry': eid in (12, 13, 14) or 'registry' in text,
        'defender': 'defender' in text and any(k in text for k in
                    ('disabl', 'configuration changed', 'real-time', 'tamper')),
        'office': any(o in text for o in _OFFICE),
        'failed_logon': eid in (4625, 4771, 529),
        'success_logon': eid == 4624,
        'susp_proc': (eid in (4688, 1)) and (threat or any(h in text for h in _SUSP_HINTS)),
    }


def _numeric_ts(df):
    ts = pd.to_numeric(df.get('timestamp'), errors='coerce')
    if ts.isna().all() and 'datetime' in df.columns:
        ts = pd.to_datetime(df['datetime'], errors='coerce').astype('int64', errors='ignore')
        ts = pd.to_numeric(ts, errors='coerce') / 1e9
    return ts.fillna(0.0)


def _prior_within(sorted_times, sorted_idx, t, window):
    """Return list of positions whose time is in [t-window, t)."""
    lo = bisect.bisect_left(sorted_times, t - window)
    hi = bisect.bisect_left(sorted_times, t)
    return sorted_idx[lo:hi]


def correlate(events_df, window=None, weights=None, norm=None, failed_burst=None):
    """Return (corr_features_df, corr_meta_df) aligned to events_df rows.

    corr_features_df: columns == CORRELATION_FEATURES (numeric).
    corr_meta_df: single column 'correlated_events' (human-readable).
    """
    window = config.CORRELATION_WINDOW_SECONDS if window is None else window
    weights = config.CORRELATION_WEIGHTS if weights is None else weights
    norm = config.CORRELATION_NORM if norm is None else norm
    failed_burst = config.FAILED_LOGIN_BURST if failed_burst is None else failed_burst

    df = events_df.reset_index(drop=True).copy()
    n = len(df)
    feats = {k: [0] * n for k in CORRELATION_FEATURES}
    notes = [""] * n

    if n == 0 or not config.CORRELATION_ENABLED:
        fdf = pd.DataFrame(feats, columns=CORRELATION_FEATURES)
        return fdf, pd.DataFrame({'correlated_events': notes})

    ts = _numeric_ts(df).tolist()
    comp = df.get('Computer Name', pd.Series([''] * n)).fillna('').astype(str).tolist()
    flags = []
    users = []
    for i in range(n):
        row = df.iloc[i]
        text = _text(row)
        flags.append(_classify(row, text))
        users.append(_user(row))

    # Index events per host by type -> sorted (time, position) for fast lookback.
    from collections import defaultdict
    host_type_times = defaultdict(lambda: defaultdict(list))   # host -> type -> [(t,pos)]
    for i in range(n):
        for typ, on in flags[i].items():
            if on:
                host_type_times[comp[i]][typ].append((ts[i], i))
    # sort each list
    sorted_cache = {}

    def get_sorted(host, typ):
        key = (host, typ)
        if key not in sorted_cache:
            lst = sorted(host_type_times[host][typ])
            sorted_cache[key] = ([t for t, _ in lst], [p for _, p in lst])
        return sorted_cache[key]

    def prior(host, typ, t):
        times, idxs = get_sorted(host, typ)
        return _prior_within(times, idxs, t, window)

    for i in range(n):
        f = flags[i]
        host = comp[i]
        t = ts[i]
        fired = []

        # 1. PowerShell -> Service install (mark on service event)
        if f['service']:
            ps_prior = prior(host, 'ps', t)
            if ps_prior:
                feats['corr_powershell_service'][i] = 1
                fired.append("PowerShell->ServiceInstall")

        # 2. PowerShell -> Registry -> Defender change (mark on defender event)
        if f['defender']:
            reg_prior = prior(host, 'registry', t)
            reg_with_ps = False
            for rp in reg_prior:
                if prior(host, 'ps', ts[rp]):
                    reg_with_ps = True
                    break
            if reg_with_ps:
                feats['corr_ps_registry_defender'][i] = 1
                fired.append("PowerShell->Registry->DefenderChange")

        # 3. Office -> PowerShell (mark on PS event)
        if f['ps']:
            if flags[i]['office'] or prior(host, 'office', t):
                feats['corr_office_powershell'][i] = 1
                fired.append("Office->PowerShell")

        # 4. Multiple failed logins -> success (mark on success event, per user)
        if f['success_logon']:
            failed_times, failed_idx = get_sorted(host, 'failed_logon')
            recent = _prior_within(failed_times, failed_idx, t, window)
            # count failures for the same user if we can, else host-wide
            same_user = [p for p in recent if not users[i] or users[p] == users[i]]
            count = len(same_user) if same_user else len(recent)
            if count >= failed_burst:
                feats['corr_failed_then_success'][i] = 1
                fired.append("%dFailedLogins->Success" % count)

        # 5. Suspicious process chain (mark on later suspicious proc)
        if f['susp_proc'] and prior(host, 'susp_proc', t):
            feats['corr_suspicious_chain'][i] = 1
            fired.append("SuspiciousProcessChain")

        # correlation score (weighted, normalised, clipped)
        score = 0.0
        for k, w in weights.items():
            score += w * feats[k][i]
        feats['correlation_score'][i] = round(max(0.0, min(1.0, score / norm)), 4)
        notes[i] = "; ".join(fired)

    fdf = pd.DataFrame(feats, columns=CORRELATION_FEATURES)
    return fdf, pd.DataFrame({'correlated_events': notes})
