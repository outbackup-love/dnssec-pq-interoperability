# Workflows

Task-oriented recipes for the main toolkit routines. Run commands from the repository root and point scratch output at a disposable `--work-dir`.

## 1. Sign and verify a zone

Write an unsigned zone to `./work/example.zone`:

```dns
$ORIGIN example.test.
$TTL 300
@ IN SOA ns1.example.test. hostmaster.example.test. 2026121601 300 60 86400 300
@ IN NS ns1.example.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
```

Generate keys, sign, and verify with the DS digest produced by Mint:

```sh
mkdir -p ./work
openssl genpkey -algorithm ML-DSA-44 -out ./work/ksk.pem
openssl genpkey -algorithm ML-DSA-44 -out ./work/zsk.pem
python3 mint/sign-mtl19.py ./work/example.zone \
  --algorithm 19 --ksk ./work/ksk.pem --zsk ./work/zsk.pem \
  --nsec3 --zonemd sha384 --zonemd sha512 \
  --out ./work/example.signed --ds-out ./work/example.ds
ds=$(awk '$5==19 {print $7}' ./work/example.ds)
python3 assay/verify-mtl19.py ./work/example.signed "$ds" \
  --require-algorithms 19 --json
python3 assay/verify-zonemd.py --require-all ./work/example.signed
```

Expected Assay status: `CRYPTO PASS`, `COVERAGE PASS`, `DENIAL PASS`, final `PASS`; JSON ends with `"ok": true`.

## 2. Sign and verify mixed algorithms

Repeat `--alg-key ALG:KSK[:ZSK]` for each algorithm. Assay requires every listed algorithm to cover every RRset when `--require-algorithms` is supplied.

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ./work/p256.pem
python3 mint/sign-mtl19.py ./work/example.zone \
  --alg-key 13:./work/p256.pem \
  --alg-key 18:./work/k18-ksk.pem:./work/k18-zsk.pem \
  --alg-key 19:./work/k19-ksk.pem:./work/k19-zsk.pem \
  --nsec3 --out ./work/mixed.signed --ds-out ./work/mixed.ds
ds=$(awk '$5==19 {print $7}' ./work/mixed.ds)
python3 assay/verify-mtl19.py ./work/mixed.signed "$ds" \
  --require-algorithms 13,18,19
```

For downgrade policy behaviour, run the mixed policy fixtures against patched NSD and Unbound:

```sh
python3 mint/gen-policy-zones.py --out-dir ./work/policy-zones --work-dir ./work
python3 mint/validate-policy-fixtures.py \
  --fixtures ./work/policy-zones \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/policy --report ./work/policy-report.json
```

Expected: 11 scenarios, 0 failed; with `harden-algo-downgrade: yes` every supported DS algorithm must validate, and with `no` one valid path is sufficient.

## 3. Exercise failure paths

Mint can inject faults to confirm verifier and resolver rejection:

```sh
python3 mint/sign-mtl19.py ./work/example.zone \
  --algorithm 19 --ksk ./work/ksk.pem --zsk ./work/zsk.pem \
  --fault bad-a --fault omit-www-a \
  --out ./work/broken.signed --ds-out ./work/broken.ds
python3 assay/verify-mtl19.py ./work/broken.signed --require-algorithms 19
```

Expected: non-zero exit with `FAIL`; an RRSIG for the corrupted RRset reports `CRYPTO FAIL`. Fault names are listed in `docs/TOOLS.md`; append `:ALG` to target one algorithm in a mixed zone.

For the full per-algorithm matrix, generate and validate the ten symmetric scenarios (including expired, future, bad DNSKEY, bad DS, NSEC3 and wildcard):

```sh
python3 mint/gen-test-zones.py --out-dir ./work/fixture-zones --work-dir ./work
python3 mint/validate-fixtures.py \
  --fixtures ./work/fixture-zones \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/fixtures --report ./work/fixtures-report.json
```

Expected: 90 scenarios (10 each for 7, 8, 10, 13, 14, 15, 16, 18, 19), 0 failed.

## 4. Sign and verify CDS/CDNSKEY records

Mint treats `CDS` and `CDNSKEY` as signed zone RRsets; Assay strictly parses their fields and verifies their RRSIGs:

```dns
@ IN CDS 65115 19 2 3187EABD932A80A433ED3B421F1B48DA4A7E8C548DAE69F1C4FB7129A681352F
@ IN CDNSKEY 257 3 19 AQID
```

```sh
# Add the two lines to ./work/example.zone, then sign:
python3 mint/sign-mtl19.py ./work/example.zone \
  --algorithm 19 --ksk ./work/ksk.pem --zsk ./work/zsk.pem \
  --out ./work/cds.signed --ds-out ./work/cds.ds
python3 assay/verify-mtl19.py ./work/cds.signed \
  --require-algorithms 19
```

Expected output includes `ALG19 CDS` and `ALG19 CDNSKEY` verification lines. Publishing those records to a parent or registry and performing hold-down transitions happens outside these offline tools; the repository archives the lab captures for that exchange under `evidence/`.

## 5. Rehearse a KSK rollover

Generate the six local stages and validate them with stock NSD and patched Unbound:

```sh
python3 mint/rollover-lab/gen-rollover-stages.py --work-dir ./work/rollover-gen
python3 mint/rollover-lab/validate-rollover-stages.py \
  --stages ./work/rollover-gen \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir ./work/rollover --report ./work/rollover-report.json
```

Expected: 6 stages, 0 failed, covering:

1. `s0-baseline`: K1 published and trusted.
2. `s1-prepublish-k2`: K2 in DNSKEY, unsigned by K2.
3. `s2-double-ds`: DS1 and DS2 in parent.
4. `s3-activate-k2`: K2 signs DNSKEY.
5. `s4-remove-ds1`: only DS2 in parent.
6. `s5-retire-k1`: K1 removed from DNSKEY; private key retained for rollback.

For the larger controller and cached-validator recovery, see `docs/ROLLOVER.md`.

## 6. Verify a live delegation chain

`verify-chain.py` queries DNS for parent zones from the root anchors and validates the local signed child file:

```sh
python3 assay/verify-chain.py ./work/example.signed \
  --strict-chain --require-algorithms 19 --json
python3 assay/verify-chain.py ./work/example.signed \
  /path/to/root-anchors.txt --json
```

Expected: parent DS/DNSKEY validation, exact DS-to-DNSKEY matching and child Assay checks pass; JSON reports `chain_ok`, `crypto_ok`, `coverage_ok`, `denial_ok` and `ok`. This routine needs DNS resolution; offline CI does not run it.

## 7. Check service-authentication records

Zones can include TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP, CAA and HTTPS/SVCB records. Sign them with Mint and verify the encoding, signatures and ZONEMD:

```sh
python3 tests/test-service-auth.py --work-dir ./work/service-auth
python3 tests/test-service-auth.py --work-dir ./work/service-auth \
  --bind-bin <bind-9.21-prefix> --ldns-verify <patched-ldns-verify-zone>
```

Expected: 28 base checks, 29 with BIND, 30 with BIND and patched ldns. The test builds a zone carrying all supported service-auth types, checks exact wire bytes from `dns_rdata.py`, and rejects malformed presentations. Certificate hash matching, SSH key matching and OpenPGP packet parsing are application-layer checks outside DNSSEC validation.

## 8. Run independent differential checks

Compare Mint and Assay with independent libraries and verifiers:

```sh
python3 tests/differential.py --work-dir ./work/differential \
  --bind-bin <bind-9.21-prefix> \
  --liboqs <path-to-liboqs.so> \
  --ldns-verify <patched-ldns-verify-zone>
```

Expected: 21 checks with all optional tools supplied. BIND `dnssec-verify` covers algorithms 7, 8, 10, 13, 14, 15, 16 and 18; patched `ldns-verify-zone` covers algorithm 19.

## 9. Regenerate and check vectors

```sh
for alg in 7 8 10 13 14 15 16 19; do
  python3 mint/verify-vectors.py "mint/vectors/alg${alg}-vectors.json" --work-dir ./work
done
python3 mint/gen-vectors.py --out-dir ./work/vectors-new --work-dir ./work
python3 mint/verify-vectors.py ./work/vectors-new/alg19-vectors.json --work-dir ./work
```

Expected check counts: `alg7` 34, `alg8` 39, `alg10` 37, `alg13` 35, `alg14` 35, `alg15` 38, `alg16` 38, `alg19` 87 (algorithms 18 and 19). Algorithm 7/8/10/15/16 and 18/19 outputs regenerate byte-identically; ECDSA 13/14 signatures are randomised and verified.

## 10. Compare public resolver behaviour

`mint/resolver-matrix.py` sends read-only `dig +dnssec +tcp` queries through the configured resolvers and writes JSON and Markdown:

```sh
python3 mint/resolver-matrix.py \
  --zones mint/public-matrix-config.json \
  --out-json ./work/matrix.json --out-md ./work/matrix.md
```

Use `--resolvers` to select names from the built-in list or `--resolvers-file` with a JSON list of `[name, server, port, description]`. The archived 25-zone snapshot across seven resolvers is in `evidence/alg19-resolver-matrix-20261215-refresh/`; `docs/TEST-ZONES.md` summarises the observed resolver classes.

## 11. Modern records, compact denial and RFC 9980

Exercise the new record types and wire checks:

```sh
python3 tests/test-new-records.py --work-dir ./work/new-records
```

This covers `LOC`, `APL`, `IPSECKEY`, `HIP`, `DHCID`, `CSYNC`, `DSYNC`,
`DELEG`/`DELEGPARAM`, `RESINFO`, `AMTRELAY`, `EUI48`/`EUI64`, plus RFC 9824
compact denial with `NXNAME`.

Verify the committed RFC 9824 compact-denial fixtures:

```sh
python3 assay/verify-mtl19.py mint/compact-fixtures/compact-nsec.signed \
  --at-time 20261220000000 --require-algorithms 15 \
  --compact-denial nothere.compact.test.
python3 assay/verify-mtl19.py mint/compact-fixtures/compact-nsec3.signed \
  --at-time 20261220000000 --require-algorithms 15 \
  --compact-denial nothere.compact.test.
```

Create a new compact-denial fixture from a signed zone input:

```sh
python3 mint/sign-mtl19.py zonefile \
  --algorithm 15 --ksk ksk.pem --zsk zsk.pem \
  --compact-denial nothere.example.test. \
  --out compact-nsec.signed
```

Add `--nsec3` to produce the NSEC3 compact form. A normal signed zone refuses
`NXNAME` as ordinary RDATA because it is a meta-type used only in denial
bitmaps.

Check the RFC 9980 OpenPGP v6/PQC `OPENPGPKEY` fixture and packet structure:

```sh
python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980
```

See `docs/NEW-STANDARDS.md` for record formats, status and limits.

## 12. Run the real NSD/Unbound operational suite

Build the full showme zone, serve it through patched NSD, and validate every
record type through patched Unbound and stock Unbound:

```sh
python3 tests/operational-suite.py --work-dir ./work/operational \
  --nsd /path/to/patched-nsd --unbound /path/to/patched-unbound \
  --stock-unbound /path/to/stock-unbound
```

The suite checks AD, RRSIG coverage, exact wire bytes for new record types,
UDP truncation and TCP fallback for the large OPENPGPKEY RRset, NSEC NXDOMAIN,
and per-type corrupt-signature rejection. `mint/gen-showme-zone.py` builds the
zone; `mint/to-nsd-generic.py` prepares RFC 3597 generic presentation for older
NSD parsers.
