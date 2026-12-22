# Workflows

Recipes run from the repository root and write scratch output under `--work-dir`.

## Sign and verify a zone

```sh
mkdir -p ./work
cat > ./work/example.zone <<'ZONE'
$ORIGIN example.test.
$TTL 300
@ IN SOA ns1.example.test. hostmaster.example.test. 2026121601 300 60 86400 300
@ IN NS ns1.example.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
ZONE
openssl genpkey -algorithm ML-DSA-44 -out ./work/ksk.pem
openssl genpkey -algorithm ML-DSA-44 -out ./work/zsk.pem
python3 Mint ./work/example.zone \
  --algorithm 19 --ksk ./work/ksk.pem --zsk ./work/zsk.pem \
  --nsec3 --zonemd sha384 --zonemd sha512 \
  --out ./work/example.signed --ds-out ./work/example.ds
ds=$(awk '$5==19 {print $7}' ./work/example.ds)
python3 Assay ./work/example.signed "$ds" \
  --require-algorithms 19 --json
python3 Assay ./work/example.signed --ds-file ./work/example.ds \
  --require-algorithms 19 --json
python3 ZonedUp --require-all ./work/example.signed
```

Expected Assay status: `CRYPTO PASS`, `COVERAGE PASS`, `DENIAL PASS`, final `PASS`; JSON ends with `"ok": true`.

## Mixed algorithms

Repeat `--alg-key ALG:KSK[:ZSK]` for each algorithm. `--require-algorithms` requires every listed algorithm to cover every RRset.

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ./work/p256.pem
python3 Mint ./work/example.zone \
  --alg-key 13:./work/p256.pem \
  --alg-key 18:./work/k18-ksk.pem:./work/k18-zsk.pem \
  --alg-key 19:./work/k19-ksk.pem:./work/k19-zsk.pem \
  --nsec3 --out ./work/mixed.signed --ds-out ./work/mixed.ds
python3 Assay ./work/mixed.signed --require-algorithms 13,18,19

# Algorithm 23 uses the public test keys from tools/test_gost_keys.py.
python3 - <<'PYKEY'
import sys
sys.path.insert(0, 'tools')
import test_gost_keys
open('./work/gost-ksk.pem', 'w').write(test_gost_keys.GOST_KSK_PEM)
open('./work/gost-zsk.pem', 'w').write(test_gost_keys.GOST_ZSK_PEM)
PYKEY
python3 Mint ./work/example.zone --algorithm 23 \
  --ksk ./work/gost-ksk.pem --zsk ./work/gost-zsk.pem \
  --out ./work/gost.signed --ds-out ./work/gost.ds
python3 Assay ./work/gost.signed "$(awk '$5==23 {print $7}' ./work/gost.ds)" \
  --require-algorithms 23 --json

# Algorithm 17 uses the public test keys from tools/test_sm2_keys.py.
python3 - <<'PYKEY'
import sys
sys.path.insert(0, 'tools')
import test_sm2_keys
open('./work/sm2-ksk.pem', 'w').write(test_sm2_keys.SM2_KSK_PEM)
open('./work/sm2-zsk.pem', 'w').write(test_sm2_keys.SM2_ZSK_PEM)
PYKEY
python3 Mint ./work/example.zone --algorithm 17 \
  --ksk ./work/sm2-ksk.pem --zsk ./work/sm2-zsk.pem \
  --out ./work/sm2.signed --ds-out ./work/sm2.ds
python3 Assay ./work/sm2.signed "$(awk '$5==17 {print $7}' ./work/sm2.ds)" \
  --require-algorithms 17 --json
```

For algorithm 17 with `--nsec3`, Mint requires iterations 0 and an empty salt per RFC 9563 section 5.

Policy fixtures for downgrade behaviour:

```sh
python3 tools/gen-policy-zones.py --out-dir ./work/policy-zones --work-dir ./work
python3 tools/validate-policy-fixtures.py \
  --fixtures ./work/policy-zones \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/policy --report ./work/policy-report.json
```

Expected: 11 scenarios, 0 failed.

## Failure paths

```sh
python3 Mint ./work/example.zone \
  --algorithm 19 --ksk ./work/ksk.pem --zsk ./work/zsk.pem \
  --fault bad-a --fault omit-www-a \
  --out ./work/broken.signed --ds-out ./work/broken.ds
python3 Assay ./work/broken.signed --require-algorithms 19
```

Expected: non-zero exit with `FAIL`; corrupted RRsets report `CRYPTO FAIL`. Append `:ALG` to target one algorithm in a mixed zone.

Per-algorithm failure fixtures:

```sh
python3 tools/gen-test-zones.py --out-dir ./work/fixture-zones --work-dir ./work
python3 tools/validate-fixtures.py \
  --fixtures ./work/fixture-zones \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/fixtures --report ./work/fixtures-report.json
```

Expected: 110 scenarios, 0 failed.

## CDS and CDNSKEY

Add `CDS` and `CDNSKEY` lines to an unsigned zone, then sign and verify:

```dns
@ IN CDS 65115 19 2 3187EABD932A80A433ED3B421F1B48DA4A7E8C548DAE69F1C4FB7129A681352F
@ IN CDNSKEY 257 3 19 AQID
```

```sh
python3 Mint ./work/example.zone \
  --algorithm 19 --ksk ./work/ksk.pem --zsk ./work/zsk.pem \
  --out ./work/cds.signed --ds-out ./work/cds.ds
python3 Assay ./work/cds.signed --require-algorithms 19
```

Expected output includes `ALG19 CDS` and `ALG19 CDNSKEY` lines. Parent publication and hold-down transitions occur outside the offline tools; lab captures are under `evidence/`.

## KSK rollover rehearsal

```sh
python3 tools/rollover-lab/gen-rollover-stages.py --out-dir ./work/rollover-gen --work-dir ./work/rollover-gen
python3 tools/rollover-lab/validate-rollover-stages.py \
  --stages ./work/rollover-gen \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir ./work/rollover --report ./work/rollover-report.json
```

Expected: 6 stages, 0 failed, from `s0-baseline` to `s5-retire-k1`. Controllers and cache behaviour are in `docs/ROLLOVER.md`.

## Live delegation chain

```sh
python3 Chain-ganger ./work/example.signed \
  --strict-chain --require-algorithms 19 --json
python3 Chain-ganger ./work/example.signed \
  /path/to/root-anchors.txt --json
```

Expected: parent DS and DNSKEY checks, exact DS-to-DNSKEY matching and child Assay checks pass; JSON reports `chain_ok`, `crypto_ok`, `coverage_ok`, `denial_ok` and `ok`. This recipe needs DNS resolution; offline CI does not run it.

## Service-authentication records

```sh
python3 tests/test-service-auth.py --work-dir ./work/service-auth
python3 tests/test-service-auth.py --work-dir ./work/service-auth \
  --bind-bin <bind-9.21-prefix> --ldns-verify <patched-ldns-verify-zone>
```

Expected: 28 base checks, 29 with BIND, 30 with BIND and patched ldns.

## Differential checks

```sh
python3 tests/differential.py --work-dir ./work/differential \
  --bind-bin <bind-9.21-prefix> \
  --liboqs <path-to-liboqs.so> \
  --ldns-verify <patched-ldns-verify-zone>
```

Expected: 21 checks with every optional tool supplied.

## Vectors

```sh
for alg in 5 7 8 10 13 14 15 16 17 19 23; do
  python3 tools/verify-vectors.py "fixtures/vectors/alg${alg}-vectors.json" --work-dir ./work
done
python3 tools/verify-vectors.py fixtures/vectors/alg19-draft07-vectors.json --work-dir ./work
python3 tools/gen-vectors.py --out-dir ./work/vectors-new --work-dir ./work
python3 tools/verify-vectors.py ./work/vectors-new/alg19-vectors.json --work-dir ./work
```

Algorithm 5, 7, 8, 10, 15, 16, 17, 18, 19 and 23 outputs regenerate byte for byte. Algorithm 17 and 23 vector signing uses the deterministic test nonce. ECDSA 13 and 14 signatures are randomised and verified. `tools/verify-vectors.py` refuses Python `-O`.

External gmssl checks for algorithm 17:

```sh
python3 -m pip install --target ./work/gmssl-libs gmssl==3.2.2
python3 tests/test-sm2-external.py --work-dir ./work/sm2-external \
  --gmssl-libs ./work/gmssl-libs
```

## Public resolver matrix

```sh
python3 tools/resolver-matrix.py \
  --zones fixtures/public-matrix-config.json \
  --out-json ./work/matrix.json --out-md ./work/matrix.md
```

Use `--resolvers` for named resolvers or `--resolvers-file` with a JSON list of `[name, server, port, description]`.

## Compact denial and RFC 9980

```sh
python3 tests/test-new-records.py --work-dir ./work/new-records
python3 Assay fixtures/compact-denial/compact-nsec.signed \
  --at-time 20261220000000 --require-algorithms 15 \
  --compact-denial nothere.compact.test.
python3 Assay fixtures/compact-denial/compact-nsec3.signed \
  --at-time 20261220000000 --require-algorithms 15 \
  --compact-denial nothere.compact.test.
python3 Mint zonefile --algorithm 15 --ksk ksk.pem --zsk zsk.pem \
  --compact-denial nothere.example.test. --out compact-nsec.signed
python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980
```

Add `--nsec3` for the NSEC3 compact form. A normal signed zone refuses `NXNAME` as ordinary RDATA. See `docs/NEW-STANDARDS.md`.

## Operational and live showme checks

```sh
python3 tests/operational-suite.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --stock-unbound <stock-unbound> --work-dir ./work/operational
python3 tests/live-application-checks.py \
  --work-dir ./work/live-app --report ./live-app.txt
python3 tests/live-nxname-checks.py --report ./nxname.txt
```

See `docs/TEST-ZONES.md` for the live zones and `docs/TESTING.md` for counts.

## Operator report

```sh
python3 tests/test-operator-report.py --work-dir ./work/operator-report
python3 Operator-Report nineteen.postquantum.love \
  --zone-file evidence/alg19-draft07-cutover-20261217/after-nineteen-draft07.signed \
  --mtl-draft 07 --work-dir ./work/report \
  --out-json ./work/report/report.json --out-md ./work/report/report.md
```

The report prints a summary line; open the Markdown or JSON for sections. Add `--at-time 20261220000000` for deterministic expiry checks. Without `--zone-file` the report still checks live DS, DNSKEY, NS, SOA and resolver observations and marks offline sections `Not checked`.

Compare a record inventory against every delegated nameserver and check an explicit SSHFP owner:

```sh
python3 Operator-Report example.love \
  --inventory ./work/expected.json \
  --sshfp-owner host.example \
  --work-dir ./work/report \
  --out-json ./work/report/report.json --out-md ./work/report/report.md
```

Each inventory record shows `served_count/nameserver_count`; a record missing from any nameserver or an explicit owner with no record exits 1. Add explicit resolver expectations with `--expect-resolver NAME=STATUS[,ad|no-ad]`; use `all` to apply a policy to every resolver. Consistency alone is informational; an unexpected result or an agreed failure against a success expectation exits 1.

Measure algorithm 18/19 signing, verification and sizes with warm-up, repeated rounds and measured counters:

```sh
python3 tools/measure-mtl.py --work-dir ./work/measure \
  --counts 1,16,64,256,512 --warmup 1 --repeats 5 --repeats-512 3 \
  --seed 20261220 --out-json ./work/measure.json --out-md ./work/measure.md
```

Enable counters on a single tool run by setting `MTL_COUNTERS_OUT`:

```sh
MTL_COUNTERS_OUT=./work/assay-counters.json ASSAY_WORK=./work/assay \
  python3 Assay ./work/example.signed --profile complete --require-algorithms 19 \
  --at-time 20261220000000 --mtl-draft 07 --json
```

Check SMIMEA for an email address and use an IPv6 resolver:

```sh
python3 Operator-Report thirteen.sk8scott.love --zone-file thirteen.signed \
  --smimea-email showme@thirteen.sk8scott.love \
  --resolver 'cloudflare=[2606:4700:4700::1111]' \
  --work-dir ./work/report --out-json ./work/report/report.json --out-md ./work/report/report.md
```

Compute a DHCID value from a DHCP lease:

```sh
python3 tools/dhcid.py --lease-file ./work/dhcp.leases --family 4 \
  --fqdn client.example.love --json
python3 tools/dhcid.py --client-id 01:07:08:09:0a:0b:0c --fqdn chi.example.com. \
  --identifier-kind option
```

Expected second command output: `AAEBOSD+XR3Os/0LozeXVqcNc7FwCfQdWL3b/NaiUDlW2No=`.
