# Build and test

## Requirements

- Python 3.10+ and OpenSSL 3.5+ with ML-DSA-44 (verified with OpenSSL 3.5.3; the lab stack also builds with 4.0.4).
- Patched NSD 4.10.1 and patched Unbound 1.21.0 for fixture validation and live lab-zone checks.
- Optional differential tools: Python cryptography, liboqs shared library, BIND 9.21 `dnssec-verify` and patched `ldns-verify-zone`.

Signing and offline Assay verification require only Python and OpenSSL.

## Vectors and regression checks

```sh
for alg in 7 8 10 13 14 15 16 19; do
  python3 mint/verify-vectors.py "mint/vectors/alg${alg}-vectors.json" --work-dir ./work
done
python3 mint/gen-vectors.py --out-dir ./vectors-new --work-dir ./work
python3 assay/test-verifier.py --work-dir ./work/assay-tests
python3 tests/test-service-auth.py --work-dir ./work/service-auth
python3 tests/test-new-records.py --work-dir ./work/new-records
python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980
```

Optional independent-verifier checks for the service-auth zone:

```sh
python3 tests/test-service-auth.py --work-dir ./work/service-auth \
  --bind-bin <bind-9.21-prefix> \
  --ldns-verify <patched-ldns-verify-zone>
```

Differential checks:

```sh
python3 tests/differential.py --work-dir ./work/differential \
  --bind-bin <bind-9.21-prefix> \
  --liboqs <path-to-liboqs.so> \
  --ldns-verify <patched-ldns-verify-zone>
```

## Fixtures

Generate deterministic fixtures:

```sh
python3 mint/gen-test-zones.py --work-dir ./work
python3 mint/gen-policy-zones.py --work-dir ./work
```

Validate with patched NSD and Unbound:

```sh
python3 mint/validate-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/fixtures --report ./fixtures-validation.json
python3 mint/validate-policy-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/policy --report ./policy-validation.json
```

Committed reports: `mint/fixtures/validation-report.json` (90/90) and `mint/policy-fixtures/validation-report.json` (11/11).

Rollover fixtures:

```sh
python3 mint/rollover-lab/gen-rollover-stages.py --work-dir ./work/rollover-gen
python3 mint/rollover-lab/validate-rollover-stages.py \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir ./work/rollover --report ./rollover-validation.json
```

## Patched Verisign stack for public lab zones

- Fedora 45, GCC 16.2.1, OpenSSL 4.0.4, liboqs 0.16.0.
- `MTL` `fa19f72` + `patches/alg19-mtl-cshake.patch`.
- `mtl-mode-ldns` `29d32aa` + `patches/alg19-ldns-19.patch`.
- `mtl-mode-nsd` `e8a1293` + `patches/alg19-nsd-19.patch`.
- `mtl-mode-unbound` `15e5744` + `patches/alg19-unbound-19.patch` and `patches/alg19-unbound-openssl4.patch`.

Build order: liboqs → MTL → ldns/NSD/Unbound, each with the matching include/lib and rpath flags. Patch details and verification are in `docs/PATCHES.md`; build evidence is under `evidence/`.

## Stock NSD wire test

Stock NSD 4.10.1 (`nsd-4.10.1.tar.gz`, SHA-256 `c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`), built with `--disable-systemd --without-ssl`, serves an independent-signer zone with no Verisign NSD patch. Evidence: `evidence/alg19-independent-wire-20261215/`.

## Fixture names

Fixture zone names use `.suite.sk8scott.love.` because Unbound answers names under `.test.` from its built-in local zone before configured forward-zones.
