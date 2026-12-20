#!/usr/bin/env bash
# Generate extra local test zones for the BIND dnssec-verify benchmark.
# Outputs only under .../dedup-designs-20261220/bind/zones-extra/.
set -euo pipefail
BASE=<workdir>
OUT="$BASE/bind/zones-extra"
MINT=<repo>/Mint
ZONES="$BASE/zones"
mkdir -p "$OUT/work-ksk" "$OUT/work-zsk" "$OUT/work"

# Algorithm 13 control keys (P-256 KSK and ZSK)
if [ ! -f "$OUT/ksk13.pem" ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT/ksk13.pem"
fi
if [ ! -f "$OUT/zsk13.pem" ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT/zsk13.pem"
fi

SIGN_COMMON=(--zonemd sha384 --zonemd sha512
  --inception 20261215000000 --expiration 20270114000000 --quiet)

# Unsigned 512-RRset zone with the same bench.mtl.test template as measure-mtl.py
python3 - "$OUT/bench-512.zone" <<'PY'
import sys
count = 512
lines = [
    '$ORIGIN bench.mtl.test.',
    '$TTL 300',
    '@ IN SOA ns1.bench.mtl.test. hostmaster.bench.mtl.test. 2026122001 300 60 86400 300',
    '@ IN NS ns1.bench.mtl.test.',
    '@ IN A 192.0.2.10',
    'ns1 IN A 192.0.2.53',
]
for i in range(count):
    lines.append(f'r{i:05d} IN A 192.0.2.{1 + (i % 254)}')
open(sys.argv[1], 'w').write('\n'.join(lines) + '\n')
PY

# Algorithm 13 control, counts 1 16 64 256 512
for n in 1 16 64 256 512; do
  if [ "$n" = "512" ]; then zonefile="$OUT/bench-512.zone"; else zonefile="$ZONES/bench-$n.zone"; fi
  echo "sign alg13 $n" >&2
  nice -n 19 python3 "$MINT" "$zonefile" \
    --algorithm 13 --ksk "$OUT/ksk13.pem" --zsk "$OUT/zsk13.pem" \
    "${SIGN_COMMON[@]}" \
    --out "$OUT/alg13-$n.signed" --ds-out "$OUT/alg13-$n.ds" \
    --work-dir "$OUT/work/sign-alg13-$n"
done

# Algorithm 18 and 19 variants at 512 RRsets (one signing pass each)
if [ "${SKIP_512:-0}" != "1" ]; then
  for spec in "18 alg18" "19 alg19-full" "19 alg19-dedup"; do
    set -- $spec
    alg=$1; variant=$2
    extra=()
    if [ "$alg" = "19" ]; then
      extra=(--mtl-draft 07)
      if [ "$variant" = "alg19-dedup" ]; then
        extra+=(--mtl-dedup)
      fi
    fi
    echo "sign $variant 512" >&2
    nice -n 19 python3 "$MINT" "$OUT/bench-512.zone" \
      --algorithm "$alg" --ksk "$ZONES/ksk.pem" --zsk "$ZONES/zsk.pem" \
      "${SIGN_COMMON[@]}" "${extra[@]}" \
      --out "$OUT/$variant-512.signed" --ds-out "$OUT/$variant-512.ds" \
      --work-dir "$OUT/work/sign-$variant-512"
  done
fi
sha256sum "$OUT"/*.signed > "$OUT/SHA256SUMS"
