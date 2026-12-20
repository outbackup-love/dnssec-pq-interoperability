#!/usr/bin/env bash
# Re-sign the algorithm-19 test zones on lab host.
#   quanta-classic.sk8scott.love : 13 + 18 + 19 (valid)
#   nineteen.sk8scott.love       : 19 only (valid)
#   quantum-jewels.sk8scott.love : 18 + 19 (valid)
#   cccp.sk8scott.love           : 19 only, deliberately invalid www A signature
set -euo pipefail
export LD_LIBRARY_PATH=/opt/alg19/lib
Z=/opt/alg19/zone
VERIFY=/opt/alg19/bin/verify-mtl19.py
cd "$Z"

bump_serial() {
  python3 - "$1" <<'PY'
import os, re, sys
p = sys.argv[1]
s = open(p).read()
m = re.search(r'(?m)^(\s*)(\d+)(\s*; serial)', s)
if not m:
    raise SystemExit('no serial in zone')
serial = (int(m.group(2)) + 1) % (1 << 32)
s = s[:m.start(2)] + str(serial) + s[m.end(2):]
tmp = p + '.new'
open(tmp, 'w').write(s)
os.replace(tmp, p)
print('serial', serial)
PY
}

check_alg19_full() {
  python3 - "$1" <<'PY'
import base64, sys
n = 0
for raw in open(sys.argv[1]):
    p = raw.split(';')[0].split()
    if len(p) > 12 and p[3] == 'RRSIG' and p[5] == '19':
        sig = base64.b64decode(p[12])
        n += 1
        if sig[0] != 1:
            raise SystemExit('alg19 RRSIG is not full 0x01')
if n == 0:
    raise SystemExit('no alg19 RRSIGs found')
print('alg19 full RRSIGs:', n)
PY
}

sign_valid() {
  local name=$1 expected_ds=$2; shift 2
  echo "== $name =="
  bump_serial "$name.zone"
  /opt/alg19/bin/ldns-signzone -f "$name.signed.new" -o "$name." "$name.zone" "$@"
  /opt/alg19/bin/ldns-verify-zone "$name.signed.new"
  check_alg19_full "$name.signed.new"
  MTL19_WORK=/opt/alg19/run/verify python3 "$VERIFY" "$name.signed.new" "$expected_ds"
}

sign_valid quanta-classic.sk8scott.love \
  5914E986C3BD994C60CCA8EF3A2B711D837797675E071B39BB2B4A30A0CD87D4 \
  Kquanta-classic.sk8scott.love.+013+01868 \
  Kquanta-classic.sk8scott.love.+013+23741 \
  Kquanta-classic.sk8scott.love.+018+53106 \
  Kquanta-classic.sk8scott.love.+018+46265 \
  Kquanta-classic.sk8scott.love.+019+35584 \
  Kquanta-classic.sk8scott.love.+019+18670

sign_valid nineteen.sk8scott.love \
  F88A93C427C7CDCD79430999FFBBC90D1F357C6C5CE0D201E57264E9043567A8 \
  Knineteen.sk8scott.love.+019+52625 \
  Knineteen.sk8scott.love.+019+46255

sign_valid quantum-jewels.sk8scott.love \
  CB205CEDB25C8202595C3619AFED6A6A3B2D1C2C8077EB2DEF5121CB5F998375 \
  Kquantum-jewels.sk8scott.love.+018+62773 \
  Kquantum-jewels.sk8scott.love.+018+19288 \
  Kquantum-jewels.sk8scott.love.+019+45800 \
  Kquantum-jewels.sk8scott.love.+019+23867

echo "== cccp (deliberately broken) =="
bump_serial cccp.sk8scott.love.zone
/opt/alg19/bin/ldns-signzone -f cccp.sk8scott.love.signed.new -o cccp.sk8scott.love. cccp.sk8scott.love.zone \
  Kcccp.sk8scott.love.+019+08078 \
  Kcccp.sk8scott.love.+019+53146
/opt/alg19/bin/ldns-verify-zone cccp.sk8scott.love.signed.new
python3 - cccp.sk8scott.love.signed.new <<'PY'
import base64, sys
path = sys.argv[1]
lines = open(path).read().splitlines(True)
out = []
done = False
for ln in lines:
    p = ln.split(';')[0].split()
    if (not done and len(p) > 12 and p[0] == 'www.cccp.sk8scott.love.'
            and p[3] == 'RRSIG' and p[4] == 'A' and p[5] == '19'):
        sig = p[12]
        raw = bytearray(base64.b64decode(sig))
        raw[-1] ^= 0x01
        ln = ln.replace(sig, base64.b64encode(bytes(raw)).decode(), 1)
        done = True
    out.append(ln)
if not done:
    raise SystemExit('did not find www.cccp RRSIG')
open(path, 'w').write(''.join(out))
print('corrupted www.cccp A RRSIG')
PY
check_alg19_full cccp.sk8scott.love.signed.new
set +e
MTL19_WORK=/opt/alg19/run/verify python3 "$VERIFY" cccp.sk8scott.love.signed.new \
  E50816EA5AFF37E5C5EDA13B6324851EDC3EBB512E232788AE9E905BE2B96BD4 > /opt/alg19/run/cccp-verifier.out 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ] || ! grep -q 'FAIL' /opt/alg19/run/cccp-verifier.out; then
  echo "cccp verifier unexpectedly passed" >&2
  cat /opt/alg19/run/cccp-verifier.out >&2
  exit 1
fi
echo "cccp verifier rejected as expected (rc=$rc)"

for z in quanta-classic nineteen quantum-jewels cccp; do
  mv "$z.sk8scott.love.signed.new" "$z.sk8scott.love.signed"
done
sudo -n /usr/bin/systemctl restart alg19-nsd.service
