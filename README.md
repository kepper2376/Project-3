# Project 3 - Catch the Impostor

This workspace is prepared for the Project 3 assignment.

The project contains the detector code, tuned configuration, labeled output, and report draft for Project 3.

## Expected Starter Files

Place the course starter files here:

```text
code/auth_events.csv
code/ground_truth.csv
code/impossible_travel.py
```

## Target Command

The base command shape is:

```bash
python3 catch.py code/auth_events.csv --truth code/ground_truth.csv
```

The tuned submission command is:

```bash
sh run_tuned.sh
```

That command writes `labeled_output.csv` and prints the alert list, precision, recall, false positives, and false negatives.

## Tuned Results

The tuned configuration in `tuned_config.json` produced:

```text
precision: 1.000 (10/10)
recall:    1.000 (10/10)
false positives: none
false negatives: none
```

## Completion Checklist

- Normal/Medium detectors run from one command: impossible travel, off-hours admin, brute force, password spray, and privilege escalation.
- Precision and recall print with named false positives and false negatives.
- The legitimate service account `svc_backup` is not false-flagged.
- `REPORT.docx` has an honest AI usage section.
- The report includes a CISO memo naming the tuning tradeoff and a deepfake playbook naming out-of-band controls.
