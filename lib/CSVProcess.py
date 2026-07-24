"""
CSVProcess.py
=============

Bridge between the legacy in-memory CSVDetection engine and the v3.3.1
temp-file / report() architecture that was originally written for the EVTX
pipeline.

Why this module exists
----------------------
* ``lib.EvtxDetection`` detection functions have the signature
  ``detect_events_x(file_name, shared_data)`` and persist their hits by
  appending to ``temp/_<Type>_report.csv`` files (plus summary pickles).
  ``APT-Hunter.report()`` then reads those temp files back to build the
  XLSX / TimeSketch reports.

* ``lib.CSVDetection`` detection functions have the *older* signature
  ``detect_events_x(file_name, winevent=False)`` and persist their hits by
  mutating module-level dictionaries (``CSVDetection.Security_events`` ...).
  They know nothing about temp files, so ``report()`` cannot consume them
  directly.

This module runs the (unmodified) CSVDetection functions and then serialises
their in-memory results into exactly the temp files ``report()`` expects.
No detection logic is duplicated or altered here - this is purely a data
delivery / format-adaptation layer.

Each ``process_*`` function is a top-level (picklable) callable so it can be
used as the target of a ``multiprocessing.Process``, giving CSV mode the same
"one process per log type" parallelism the EVTX pipeline already uses.
"""

import os
import pickle

import pandas as pd

import lib.CSVDetection as CSVDetection


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _finalize(events_dict, channel):
    """Turn a CSVDetection result dict into a report()-compatible DataFrame.

    ``report()`` concatenates every detection table with a ``join="inner"``
    and then explicitly selects the ``Computer Name`` and ``Channel`` columns,
    so every frame must expose them.  CSV-exported logs do not carry those
    fields, so we add them (Channel is set to the log's channel name, Computer
    Name is left blank).
    """
    df = pd.DataFrame(events_dict[0])
    if "Computer Name" not in df.columns:
        df["Computer Name"] = ""
    if "Channel" not in df.columns:
        df["Channel"] = channel
    return df


def _write_csv(df, temp_path):
    df.to_csv(temp_path, index=False)


def _dump_pickle(dataframe, pickle_path):
    """report() expects a *list* of DataFrames that it later pd.concat()s."""
    with open(pickle_path, "wb") as handle:
        pickle.dump([dataframe], handle, protocol=pickle.HIGHEST_PROTOCOL)


# ---------------------------------------------------------------------------
# Per-log-type workers (one process each, mirroring evtxdetect_auto)
# ---------------------------------------------------------------------------
def process_security(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_security_log(f, winevent)
    _write_csv(_finalize(CSVDetection.Security_events, "Security"),
               temp_dir + "_Security_report.csv")
    # Summaries owned by the security log parser (see CSVDetection):
    _dump_pickle(pd.DataFrame(CSVDetection.Security_Authentication_Summary[0]),
                 temp_dir + "Security_Authentication.pickle")
    _dump_pickle(pd.DataFrame(CSVDetection.Executed_Process_Summary[0]),
                 temp_dir + "Executed_Process_Events.pickle")


def process_system(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_system_log(f, winevent)
    _write_csv(_finalize(CSVDetection.System_events, "System"),
               temp_dir + "_System_report.csv")


def process_powershell(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_powershell_log(f, winevent)
    _write_csv(_finalize(CSVDetection.Powershell_events, "Windows PowerShell"),
               temp_dir + "_Powershell_report.csv")


def process_powershell_operational(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_powershell_operational_log(f, winevent)
    _write_csv(_finalize(CSVDetection.Powershell_Operational_events,
                         "Microsoft-Windows-PowerShell/Operational"),
               temp_dir + "_Powershell_Operational_report.csv")


def process_sysmon(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_Sysmon_log(f, winevent)
    _write_csv(_finalize(CSVDetection.Sysmon_events,
                         "Microsoft-Windows-Sysmon/Operational"),
               temp_dir + "_Sysmon_report.csv")


def process_terminal(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_TerminalServices_LocalSessionManager_log(f, winevent)
    df = _finalize(CSVDetection.TerminalServices_events,
                   "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
    # report() derives its Terminal Services logon summary from a 'User'
    # column on the events table; the CSV events dict does not carry one, so
    # add an empty column to keep report() working (summary will be empty).
    if "User" not in df.columns:
        df["User"] = ""
    _write_csv(df, temp_dir + "_TerminalServices_report.csv")


def process_winrm(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_Microsoft_Windows_WinRM_CSV_log(f, winevent)
    _write_csv(_finalize(CSVDetection.WinRM_events,
                         "Microsoft-Windows-WinRM/Operational"),
               temp_dir + "_WinRM_events_report.csv")


def process_defender(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_windows_defender_log(f, winevent)
    _write_csv(_finalize(CSVDetection.Windows_Defender_events,
                         "Microsoft-Windows-Windows Defender/Operational"),
               temp_dir + "_Defender_report.csv")


def process_scheduledtask(files, temp_dir, output, winevent=True):
    for f in files:
        CSVDetection.detect_events_scheduled_task_log(f, winevent)
    _write_csv(_finalize(CSVDetection.ScheduledTask_events,
                         "Microsoft-Windows-TaskScheduler/Operational"),
               temp_dir + "_ScheduledTask_report.csv")
