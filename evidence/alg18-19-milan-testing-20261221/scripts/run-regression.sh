#!/usr/bin/env bash
# Run offline regression suites of toolkit 0.4.1 on Onesies (EPYC-Milan).
set -u
ROOT="$HOME/dedup-test-20261221"
REL="$ROOT/release"
OUT="$ROOT/logs/regression"
mkdir -p "$OUT" "$ROOT/work"

export PATH="/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
unset MTL_COUNTERS_OUT MTL_PROCESS_TAG MTL_CSHAKE_C MTL_CSHAKE_C_MODE ASSAY_WORK

echo "== host facts =="
date -u +"%Y-%m-%dT%H:%M:%SZ"
hostname
uname -srmo
cat /etc/os-release | grep -E '^(PRETTY_NAME|VERSION_ID)='
python3 --version
command -v python3
openssl version
command -v openssl
python3 -c 'import ssl; print("python ssl:", ssl.OPENSSL_VERSION)'
gcc --version | head -1
cc --version | head -1
nproc
uptime
df -h "$HOME" /
free -h
echo "== end host facts =="

run_test() {
  local name="$1"; shift
  local log="$OUT/${name}.log"
  echo "=== RUN $name: $*"
  local start end rc
  start=$(date +%s.%N)
  "$@" >"$log" 2>&1
  rc=$?
  end=$(date +%s.%N)
  local wall
  wall=$(python3 -c "print(f'{$end-$start:.3f}')" 2>/dev/null || echo "?")
  echo "$name rc=$rc wall_s=$wall"
  echo "rc=$rc wall_s=$wall cmd=$*" > "$OUT/${name}.status"
  tail -5 "$log"
  echo "---"
}

cd "$REL"
run_test test-generic-canonical python3 tests/test-generic-canonical.py --work-dir "$ROOT/work/generic-canonical"
run_test test-assay python3 tests/test-assay.py --work-dir "$ROOT/work/assay"
run_test test-mldsa44 python3 tests/test-mldsa44.py --work-dir "$ROOT/work/mldsa44"
run_test test-new-records python3 tests/test-new-records.py --work-dir "$ROOT/work/new-records"
run_test test-service-auth python3 tests/test-service-auth.py --work-dir "$ROOT/work/service-auth"
run_test test-mtl-counters python3 tests/test-mtl-counters.py --work-dir "$ROOT/work/mtl-counters"

for vec in fixtures/vectors/alg*-vectors.json; do
  base=$(basename "$vec" .json)
  run_test "vectors-$base" python3 tools/verify-vectors.py "$vec" --work-dir "$ROOT/work/vectors/$base"
done

echo "== summary =="
for f in "$OUT"/*.status; do
  echo "$(basename "$f" .status): $(cat "$f")"
done
date -u +"%Y-%m-%dT%H:%M:%SZ"
