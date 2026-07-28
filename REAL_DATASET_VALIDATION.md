# Real Windows-APT 2025 Dataset - Validation & Fixes

Validation used the REAL dataset in `Datasets/WindowsAPT2025/` (no synthetic data,
mock CSVs, or assumed schema). Original APT-Hunter detection logic unchanged.

## 1. Files modified
- lib/datasets/DatasetLoader.py : structure-based recognize(); new resolve_columns(),
  detect_dataset() (diagnostics), to_rule_engine_csvs() (dataset -> per-channel native CSVs).
- lib/datasets/__init__.py      : export detect_dataset, to_rule_engine_csvs, resolve_columns.
- APT-Hunter.py                 : csv_auto_detect() recognizes datasets, prints DATASET
  DETECTION block, converts and routes per-channel CSVs THROUGH the real rule engine;
  clean_temp_dir() rewritten to never crash.

## 2. Bugs fixed
BUG 1 - Dataset rejected ("Skipping unrecognized CSV file").
  Why: real dataset is a flattened Wazuh/Elasticsearch export - UTF-8 BOM, 377 columns,
  dotted names like _source.data.win.system.eventID and _source.data.win.system.message.
  Old recognize() used exact-name matching (id/eventid/message) so nothing matched.
  Fix: structure-based resolve_columns() matches by end-of-name; tolerates ordering,
  extra columns, whitespace, BOM, renamed/optional columns. Recognized when an event-ID
  column AND a message column resolve.

BUG 2 - Dataset never reached the rule engine.
  Why: prior integration fed dataset events straight to ML, bypassing the engine.
  Fix: to_rule_engine_csvs() converts (chunked, BOM-aware) into per-channel CSVs in the
  engine's native 6-col layout (Level,Date and Time,Source,Event ID,Task Category,Details)
  with Details = _source.data.win.system.message (fallback _source.full_log), written with
  collector filenames (Security.csv, Sysmon.csv, System.csv, ...) and fed to the REAL engine.
  Pipeline: Dataset -> Rule Engine -> Correlation -> ML -> MITRE -> Decision Support -> Excel.

BUG 3 - clean_temp_dir() crash (WinError 5 / PermissionError).
  Why: bare os.remove/os.rmdir raised on open/read-only files, crashing after the report
  was written. Fix: shutil.rmtree with an onerror handler that ADDS write while preserving
  read/execute and retries, then downgrades failures to warnings; also cleans the dataset
  work dir. Never crashes.

## 3. Exact validation command
  python APT-Hunter.py -p run_real --csv -o ValReal --ml --mlthreshold 0.6
  (run_real/ contains the real file Datasets/WindowsAPT2025/22-December.csv)

## 4. Final validation output (real 22-December.csv)
  DATASET DETECTION -> Recognized: YES | Type: Windows-APT 2025
    resolved event_id=_source.data.win.system.eventID, message=_source.data.win.system.message
  Dataset converted: 1173 rows read, 729 routed to ['security','sysmon','system']
  ML SUMMARY: Engine=Random Forest | Events Parsed 1173 | Rule Engine Detections 41 |
    Passed to ML 41 | Correlation 2 | Predictions 41 | Filtered by threshold 38 |
    Written to Possible_APTs 3 | Highest 85.5%
  Rule engine detections: Service Start Type Changed (36), Service installed (2),
    [T1082] System Information Discovery, [T1059] wscript/cscript, [T1086] PowerShell suspicious arg
  Possible_APTs rows: T1082 Discovery (74.5%,risk73.9); T1059 Execution (74.5%,risk59.7);
    T1086 Execution (85.5%,risk79.4)
  Report: ValReal/ValReal_Report.xlsx (20 sheets incl Possible_APTs)
  Cleanup: warnings only (sandbox) - NO crash. Finished in ~0.5s.

Stages: recognized OK | parsed OK | rule engine OK (41) | correlation OK | ML OK |
        MITRE OK | Decision Support OK | Possible_APTs populated OK | cleanup no-crash OK

## 5. Confirmation
Used the REAL Windows-APT 2025 dataset supplied in the project (Datasets/WindowsAPT2025/),
real capture 22-December.csv; combined.csv confirmed recognized with its real 377-column
Wazuh schema via detect_dataset()/recognize(). combined.csv (247 MB) uses the identical,
size-independent chunked path; the per-day file is used for a fast reproducible run.
