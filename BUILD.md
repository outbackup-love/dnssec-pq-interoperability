# Build and test

## Requirements

- Python 3.10+ and OpenSSL 3.5+ with ML-DSA-44. Verified with OpenSSL 3.5.3; the lab stack also builds with 4.0.4.
- Algorithm 17 needs Python only. The optional Unbound algorithm-17 patch needs OpenSSL built with SM2 and SM3 enabled (the OpenSSL default provider).
- Algorithm 23 needs Python only. The optional Unbound algorithm-23 patch needs the OpenSSL `gostprov` provider module; it loads `default` and `gostprov` programmatically and does not require `OPENSSL_CONF`.
- Patched NSD 4.10.1 and patched Unbound (1.26.3 on the `c2ba247` fork base for algorithm 19) for fixture validation and live lab-zone checks.
- Optional differential tools: Python cryptography, liboqs shared library, BIND 9.21 `dnssec-verify` and patched `ldns-verify-zone`.
- Optional native cSHAKE128 helper: a C11 compiler (`cc`/`gcc`) for `csrc/mtlcshake.c`. Python cSHAKE128 remains the default reference path; `Assay --hash-backend native` and `Chain-ganger --hash-backend native` require the built shared library, and `auto` falls back to Python when it is absent.

## Optional native cSHAKE128 backend

```sh
cc -O2 -shared -fPIC -Wall -Wextra -o libmtlcshake.so csrc/mtlcshake.c
python3 Assay zone.signed --hash-backend native --json
python3 Assay zone.signed --hash-backend auto --json
```

`MTL_CSHAKE_LIB=/path/to/libmtlcshake.so` overrides the default lookup beside `mldsa44.py`. Add `-DMTL_DISABLE_COUNTERS` to compile out aggregate C counters; per-call counts remain exact. The helper keeps all sponge state per call and precomputes only the immutable `MTLLEAF`/`MTLINT` prefix states at library load (2 setup permutations). `tests/test-mldsa44.py` builds the helper into its work directory when a compiler is available and differential-tests it against the Python reference.

Mint, Assay, Chain-ganger, ZonedUp and Zone-Codecs require Python; RSA, ECDSA, EdDSA and ML-DSA-44 operations use OpenSSL. Test commands and result counts are in `docs/TESTING.md`.

## Offline checks

```sh
for alg in 7 8 10 13 14 15 16 17 19 23; do
  python3 tools/verify-vectors.py "fixtures/vectors/alg${alg}-vectors.json" --work-dir ./work
done
python3 tools/verify-vectors.py fixtures/vectors/alg19-draft07-vectors.json --work-dir ./work
python3 tools/gen-vectors.py --out-dir ./vectors-new --work-dir ./work
python3 tests/test-mldsa44.py --work-dir ./work/mldsa44
python3 tests/test-dsdigest.py --work-dir ./work/dsdigest
python3 tests/test-assay.py --work-dir ./work/assay-tests
python3 tests/test-chain-ganger.py --work-dir ./work/chain-ganger
python3 tests/test-service-auth.py --work-dir ./work/service-auth
python3 tests/test-new-records.py --work-dir ./work/new-records
python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980
python3 tests/test-operator-report.py --work-dir ./work/operator-report
python3 tests/test-dhcid.py --work-dir ./work/dhcid
python3 tests/test-mtl-counters.py --work-dir ./work/mtl-counters
python3 tests/test-generic-canonical.py --work-dir ./work/generic-canonical
```

External algorithm 17 validation with gmssl:

```sh
python3 -m pip install --target ./work/gmssl-libs gmssl==3.2.2
python3 tests/test-sm2-external.py --work-dir ./work/sm2-external \
  --gmssl-libs ./work/gmssl-libs
```

Optional independent verifier checks for the service-auth zone:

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

Optional patched-BIND draft 07 cross-check:

```sh
python3 tests/test-bind-crosscheck.py \
  --bind-bin <patched-bind-build-dir> --work-dir ./work/bind-crosscheck
```

BIND implementation scope, upstream MR and limits: `docs/BIND-ALG19.md`.

## Fixtures

```sh
python3 tools/gen-test-zones.py --work-dir ./work
python3 tools/gen-policy-zones.py --work-dir ./work
python3 tools/validate-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/fixtures --report ./fixtures-validation.json
python3 tools/validate-policy-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/policy --report ./policy-validation.json
python3 tools/rollover-lab/gen-rollover-stages.py --out-dir ./work/rollover-gen --work-dir ./work/rollover-gen
python3 tools/rollover-lab/validate-rollover-stages.py \
  --stages ./work/rollover-gen \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir ./work/rollover --report ./rollover-validation.json
```

Committed reports: `fixtures/algorithms/validation-report.json` (110 of 110), `fixtures/policy/validation-report.json` (11 of 11) and `fixtures/rollover-lab/validation-report.json` (6 stages, 0 failed).

## Patched Verisign stack for public lab zones

- Fedora 45, GCC 16.2.1, OpenSSL 4.0.4, liboqs 0.16.0.
- `MTL` `50ad053` (`MTLLIB_1_3_3`) plus `patches/alg19-mtl-cshake.patch`.
- `mtl-mode-ldns` `29d32aa` plus `patches/alg19-ldns-19.patch`.
- `mtl-mode-nsd` `e8a1293` plus `patches/alg19-nsd-19.patch`.
- `mtl-mode-unbound` `c2ba247` (Unbound 1.26.3) plus `patches/alg19-unbound-19.patch` and `patches/alg19-unbound-openssl4.patch`. The fork also provides draft 07 framing used by `patches/draft07/`. NLnetLabs `master` `590098ff` is 1.26.4-dev and four commits ahead of fork main; the patches target fork main.
- The earlier bases `MTL` `fa19f72` and `mtl-mode-unbound` `15e5744` remain recorded for the historical captures and for `patches/alg17-unbound-sm2.patch` and `patches/alg23-unbound-gost.patch`, which are not rebased to `c2ba247`.

Build order: liboqs, MTL, then ldns, NSD and Unbound with the matching include, lib and rpath flags. Patch details and verification notes are in `docs/PATCHES.md`; build evidence is under `evidence/`.

Algorithm 17 fixture validation uses `patches/alg17-unbound-sm2.patch` on top of `patches/alg23-unbound-gost.patch`. It requires OpenSSL built with SM2 and SM3 enabled in the default provider; the SM2/SM3 code is compiled out when `OPENSSL_NO_SM2` or `OPENSSL_NO_SM3` is set. The Fedora 45 OpenSSL 4.0.4 package is built with both disabled, so a lab OpenSSL 4.0.4 build with SM2/SM3 enabled was used for the algorithm 17 fixture validation. Evidence: `evidence/alg17-rfc9563-20261216/`.

Algorithm 23 fixture validation also uses `patches/alg23-unbound-gost.patch` with the OpenSSL `gostprov` provider module (`gost-engine` provider build). The patch loads `default` and `gostprov` programmatically in a dedicated `OSSL_LIB_CTX`; no provider configuration is required. On Fedora 45, the algorithm 7 fixture pair also needs `rh-allow-sha1-signatures = yes` in `OPENSSL_CONF`; the algorithm 23 tests pass with `OPENSSL_CONF` unset. The combined algorithm 17 and 23 validation on the lab OpenSSL build records 110 of 110 scenarios passing. Evidence: `evidence/alg23-rfc9558-20261216/` and `evidence/alg17-rfc9563-20261216/`.

## Stock NSD wire test

Stock NSD 4.10.1 (`nsd-4.10.1.tar.gz`, SHA-256 `c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`), built with `--disable-systemd --without-ssl`, serves an independent-signer zone with no Verisign NSD patch. Evidence: `evidence/alg19-independent-wire-20261215/`.

## Fixture names

Fixture zone names use `.suite.sk8scott.love.` because Unbound answers names under `.test.` from its built-in local zone before configured forward zones.
