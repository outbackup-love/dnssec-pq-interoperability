#!/usr/bin/env bash
# Build/run cSHAKE v2 diagnostics on Onesies (EPYC-Milan), in host scratch only.
set -eu
ROOT="$HOME/dedup-test-20261221"
CS="$ROOT/cshake-proof-v2"
export PATH="/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
unset MTL_COUNTERS_OUT MTL_PROCESS_TAG MTL_CSHAKE_C MTL_CSHAKE_C_MODE ASSAY_WORK

mkdir -p "$CS/raw" "$CS/logs" "$CS/work"
cd "$CS"

echo "== build =="
gcc --version | head -1
gcc -O2 -shared -fPIC -Wall -Wextra -Werror -o toolkit/libmtlcshake.so csrc/mtlcshake.c
gcc -O2 -shared -fPIC -Wall -Wextra -Werror -DMTL_DISABLE_COUNTERS -o toolkit/libmtlcshake_nocount.so csrc/mtlcshake.c
sha256sum toolkit/libmtlcshake.so toolkit/libmtlcshake_nocount.so

echo "== diff_cshake_v2 =="
python3 scripts/diff_cshake_v2.py > logs/diff_cshake_v2.log 2>&1
echo "rc=$?"; tail -5 logs/diff_cshake_v2.log

echo "== concurrency_test =="
python3 scripts/concurrency_test.py > logs/concurrency_test.log 2>&1
echo "rc=$?"; python3 -c "import json;d=json.load(open('raw/concurrency_test.json'));print({k:d[k] for k in d if k not in ('runs',)})"

echo "== concurrency_wrapper counters =="
MTL_COUNTERS_OUT="$CS/raw/wrapper_counters_run.json" python3 scripts/concurrency_wrapper_test.py > logs/concurrency_wrapper_counters.log 2>&1
echo "rc=$?"; cat raw/concurrency_wrapper_test_counters.json

echo "== concurrency_wrapper nocount =="
python3 scripts/concurrency_wrapper_test.py > logs/concurrency_wrapper_nc.log 2>&1
echo "rc=$?"; cat raw/concurrency_wrapper_test_nocount.json

echo "== bench_c_direct =="
python3 scripts/bench_c_direct.py > logs/bench_c_direct.log 2>&1
echo "rc=$?"; python3 - <<'PY'
import json
d=json.load(open('raw/bench_c_direct.json'))
for s,rec in d['suites'].items():
    print('suite',s,'calls',rec.get('total_calls'))
    for k,v in rec['variants'].items():
        print(' ',k,'median',v['median_seconds'],'min',v['min_seconds'],'max',v['max_seconds'])
PY

echo "== done =="
date -u +"%Y-%m-%dT%H:%M:%SZ"
