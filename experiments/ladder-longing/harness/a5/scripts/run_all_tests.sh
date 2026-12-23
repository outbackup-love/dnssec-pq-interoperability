#!/bin/bash
# Run the full snapshot test set (suites, vectors, A5/B4 targeted tests, sparse tests).
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/toolkit"
export MTL_CSHAKE_LIB="$ROOT/toolkit/libmtlcshake.so"
W="$(mktemp -d)" || exit 1
trap 'rm -rf -- "$W"' EXIT
FAIL=0
echo "== offline suites =="
for t in dsdigest assay chain-ganger mldsa44 operator-report dhcid mtl-counters generic-canonical service-auth new-records openpgp-rfc9980; do
  out="$W/$t.log"
  if python3 "tests/test-$t.py" --work-dir "$W/$t-wd" > "$out" 2>&1; then rc=0; else rc=$?; FAIL=1; fi
  echo "$t rc=$rc :: $(tail -1 "$out")"
done
echo "== vectors =="
for v in alg19-vectors alg19-draft07-vectors; do
  out="$W/$v.log"
  if python3 tools/verify-vectors.py "fixtures/vectors/$v.json" --work-dir "$W/$v-wd" > "$out" 2>&1; then rc=0; else rc=$?; FAIL=1; fi
  echo "$v rc=$rc :: $(tail -1 "$out")"
done
echo "== A5/B4 targeted tests =="
export MTL_TOOLKIT="$ROOT/toolkit"
for t in tests_p4 tests_operation tests_a5; do
  out="$W/$t.log"
  if python3 "$ROOT/tests/$t.py" "$W/$t.json" > "$out" 2>&1; then rc=0; else rc=$?; FAIL=1; fi
  echo "$t rc=$rc :: $(tail -1 "$out")"
done
out="$W/tests_strict.log"
if python3 "$ROOT/tests/tests_strict.py" "$ROOT/fixtures/a19full-1024.signed" "$W/tests_strict.json" > "$out" 2>&1; then rc=0; else rc=$?; FAIL=1; fi
echo "tests_strict rc=$rc :: $(tail -1 "$out")"
echo "== sparse experiment tests =="
cd "$ROOT/experiments/sparse"
out="$W/tests_sparse.log"
if PYTHONPATH="$ROOT/toolkit:$ROOT/experiments/sparse" MTL_TOOLKIT="$ROOT/toolkit" \
   python3 "$ROOT/experiments/sparse/tests_sparse.py" "$W/tests_sparse.json" > "$out" 2>&1; then rc=0; else rc=$?; FAIL=1; fi
echo "tests_sparse rc=$rc :: $(tail -1 "$out")"
echo "== smoke: fixtures verify with Assay =="
if python3 "$ROOT/toolkit/Assay" "$ROOT/fixtures/a19full-1024.signed" --profile complete \
  --require-algorithms 19 --at-time 20261222000000 --mtl-draft 07 --hash-backend native --json \
  > "$W/smoke-a19.json" 2>&1; then rc=0; else rc=$?; FAIL=1; fi
echo "assay a19full-1024 rc=$rc :: $(tail -1 "$W/smoke-a19.json" | cut -c1-80)"
if python3 "$ROOT/toolkit/Assay" "$ROOT/fixtures/a19full-1024.signed" --profile complete \
  --require-algorithms 19 --at-time 20261222000000 --mtl-draft 07 --hash-backend native \
  --mtl-engine strict --json > "$W/smoke-a19-strict.json" 2>&1; then rc=0; else rc=$?; FAIL=1; fi
echo "assay strict rc=$rc :: $(tail -1 "$W/smoke-a19-strict.json" | cut -c1-80)"
echo "exit $FAIL"
exit $FAIL
