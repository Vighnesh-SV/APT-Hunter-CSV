# Rule Engine Robustness - Full Windows-APT 2025 Validation

Goal: make the ORIGINAL APT-Hunter detection engine tolerant of incomplete
Windows event data so the ENTIRE Windows-APT 2025 dataset (incl. combined.csv,
102,011 records) completes with no worker crashes. Detection rules were NOT
changed and detections were NOT reduced.

## 1. Files modified
- lib/CSVDetection.py  (the ONLY detection-engine file changed)
    a) Added a SafeList / _safe_compile robustness shim.
    b) Made parse_datetime() tolerant of missing / variant timestamps.

(For completeness the delivered tree also contains the previously-validated
DatasetLoader recognition + rule-engine routing and the non-crashing
clean_temp_dir(); those were unchanged this round.)

## 2. Robustness fixes, why the IndexError/crash occurred, why the fix is correct

### Fix A - regex extraction IndexError (Account_Name[0], Image[0], Start_Type_Service_Name[0], ...)
WHY IT OCCURRED: the detection rules assume `SomeRegex.findall(details)` always
returns at least one match and immediately index `[0]` (or `[0][1]`). On real
Windows-APT events that legitimately lack a field, findall() returns [] and
`[0]` raised `IndexError: list index out of range`, which killed the whole
worker process (and lost every remaining detection in that file).

THE FIX: every module regex is now built with `_safe_compile()` instead of
`re.compile()`. Its `.findall()` returns a `SafeList` - a `list` subclass whose
only change is that an out-of-range INTEGER index returns an empty, index-safe
value (`_SafeStr("")`, which also supports the `[0][1]` tuple-group form) rather
than raising. `.match/.search/.sub` and every other method delegate to the real
compiled pattern unchanged.

WHY IT IS CORRECT / PRESERVES LOGIC:
- When a field IS present, `SafeList[0]` returns the exact same element as
  before -> detection behaviour is byte-for-byte identical (single-day file
  still yields 41 detections).
- When a field is MISSING, the missing value becomes "" so that rule's own
  condition (e.g. `.find("mimikatz") > -1`, `== "4688"`) evaluates to "no
  match" - the rule simply skips ITSELF, while every other rule on the same
  event, the rest of the file, and the rest of the dataset keep running.
- Only index-out-of-range on regex results is handled; all other exceptions
  propagate unchanged (nothing unrelated is suppressed).
- Detections cannot decrease: previously a crash aborted a whole worker mid-file
  (losing detections); now those files complete. On the full dataset detections
  rose 41 -> 936 precisely because the lost ones are recovered.

### Fix B - parse_datetime() crash on Kibana timestamps
WHY IT OCCURRED: combined.csv carries some timestamps in Kibana display format
`Dec 1, 2024 @ 06:24:24.979`. dateutil cannot parse the `@` separator and raised
`ParserError`, which (like the IndexError) killed the worker.

THE FIX: added the explicit Kibana format `%b %d, %Y @ %H:%M:%S.%f`, normalise a
stray ` @ ` before the dateutil fallback, and if a value is still empty/unparseable
return a fixed fallback datetime (1970-01-01) instead of raising. A single bad or
missing timestamp can never crash a worker; valid timestamps parse exactly as
before.

## 3. Final validation statistics (REAL full dataset: combined.csv)
Command:
    python APT-Hunter.py -p run_full --csv -o FullValidation --ml --mlthreshold 0.6
    (run_full/ contains the real Datasets/WindowsAPT2025/combined.csv, 102,011 records)

Result:
    Dataset Recognized       : YES (Windows-APT 2025)
    Dataset converted        : 102,011 rows read, 67,498 routed to security/sysmon/system
    IndexError occurrences   : 0
    ParserError occurrences  : 0
    Worker crash tracebacks  : 0
    Rule Engine Detections   : 936      (was 41 before the fixes - lost to crashes)
    Correlation Results      : 4
    ML Predictions           : 936  (Random Forest)
    MITRE mapping            : completed (e.g. T1053 Scheduled Task/Job, T1059, T1086)
    Decision Support         : completed
    Events Written to Possible_APTs : 9
    Report                   : FullValidation/FullValidation_Report.xlsx (20 sheets incl Possible_APTs)
    Cleanup                  : warnings only (sandbox) - NO crash
    Analysis finished in ~3s

Regression check (no reduction): single-day 22-December.csv still = 41 detections.

## 4. Confirmation
The FULL, real Windows-APT 2025 dataset supplied in the project
(Datasets/WindowsAPT2025/combined.csv, 102,011 records) was processed
end-to-end with NO worker crashes and NO IndexError/ParserError. Every stage -
recognition, conversion, rule engine, correlation, ML, MITRE, Decision Support,
Possible_APTs and the Excel report - completed successfully. Original detection
logic unchanged; detections not reduced.
