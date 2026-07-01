#!/bin/sh
python3 catch.py code/auth_events.csv \
  --truth code/ground_truth.csv \
  --max-kmh 5000 \
  --business-start 8 \
  --business-end 18 \
  --account-failure-threshold 6 \
  --spray-account-threshold 5 \
  --failure-window-minutes 30 \
  --alerts-out labeled_output.csv
