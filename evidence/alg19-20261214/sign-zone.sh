#!/usr/bin/env bash
# Re-sign nineteen.sk8scott.love with algorithms 13, 18 and 19.
set -euo pipefail
export LD_LIBRARY_PATH=/opt/alg19/lib
Z=/opt/alg19/zone
NAME=nineteen.sk8scott.love
cd "$Z"

python3 - "$NAME.zone" <<'PY'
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

KEYS=(
  Knineteen.sk8scott.love.+013+39323
  Knineteen.sk8scott.love.+013+07430
  Knineteen.sk8scott.love.+018+11923
  Knineteen.sk8scott.love.+018+40040
  Knineteen.sk8scott.love.+019+52625
  Knineteen.sk8scott.love.+019+46255
)
/opt/alg19/bin/ldns-signzone -f "$NAME.signed.new" -o "$NAME." "$NAME.zone" "${KEYS[@]}"
/opt/alg19/bin/ldns-verify-zone "$NAME.signed.new"

python3 - "$NAME.signed.new" <<'PY'
import base64, sys
n = 0
for raw in open(sys.argv[1]):
    p = raw.split()
    if len(p) > 12 and p[3] == 'RRSIG' and p[5] == '19':
        sig = base64.b64decode(p[12])
        n += 1
        if sig[0] != 1:
            raise SystemExit('alg19 RRSIG is not full 0x01')
if n == 0:
    raise SystemExit('no alg19 RRSIGs found')
print('alg19 full RRSIGs:', n)
PY

MTL19_WORK=/opt/alg19/run/verify python3 /opt/alg19/bin/verify-mtl19.py "$NAME.signed.new"
mv "$NAME.signed.new" "$NAME.signed"
sudo -n /usr/bin/systemctl restart alg19-nsd.service
