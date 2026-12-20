#!/bin/bash
set -euo pipefail
BASE=<workdir>
for spec in "3 2026122003" "4 2026122004" "5 2026122005"; do
  set -- $spec
  n=$1
  seed=$2
  d=$BASE/instrumented-run$n
  echo "START run$n seed=$seed $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  python3 "$d/scripts/sweep_instrumented.py" \
    --output-dir "$d" \
    --master-seed "$seed" \
    --counts 1,16,64,256,512 \
    --repeats 5 --repeats-512 3 \
    > "$d/logs/sweep_stdout.log" 2>&1
  python3 "$d/scripts/build_summary.py" \
    > "$d/logs/summary_stdout.log" 2>&1
  echo "DONE run$n $(date -u +%Y-%m-%dT%H:%M:%SZ)"
done
echo "ALL RUNS 3-5 COMPLETE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
