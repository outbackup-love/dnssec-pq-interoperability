# Build and test

## Requirements

- Python 3.10+ and OpenSSL 3.5+ with ML-DSA-44 (verified with 3.5.3; lab
  builds also use 4.0.4).
- Patched NSD 4.10.1 and patched Unbound 1.21.0 for fixture validation and
  live-zone checks. Signing and offline Assay checks do not require them.

## Vectors and regression checks

```sh
python3 mint/verify-vectors.py --work-dir ./work
python3 mint/verify-vectors.py mint/vectors/alg8-vectors.json --work-dir ./work
python3 mint/verify-vectors.py mint/vectors/alg13-vectors.json --work-dir ./work
python3 mint/gen-vectors.py --out-dir ./vectors-new --work-dir ./work
python3 mint/verify-vectors.py ./vectors-new/alg19-vectors.json --work-dir ./work
python3 mint/verify-vectors.py ./vectors-new/alg8-vectors.json --work-dir ./work
python3 mint/verify-vectors.py ./vectors-new/alg13-vectors.json --work-dir ./work
python3 assay/test-verifier.py --work-dir ./work/assay-tests
```

`assay/test-verifier.py` covers exact key-id binding, parser rejection,
DNSKEY/RRSIG checks, coverage, CDS/CDNSKEY round-trip and corrupt-signature
rejection.

## Fixtures

Generation uses the deterministic test seeds:

```sh
python3 mint/gen-test-zones.py --work-dir ./work
python3 mint/gen-policy-zones.py --work-dir ./work
```

Validation with patched NSD and Unbound:

```sh
python3 mint/validate-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work --report ./fixtures-validation.json
python3 mint/validate-policy-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work --report ./policy-validation.json
```

The committed reports are `mint/fixtures/validation-report.json` (40/40) and
`mint/policy-fixtures/validation-report.json` (11/11).

## Patched Verisign stack for public lab zones

- Fedora 45, GCC 16.2.1, OpenSSL 4.0.4, liboqs 0.16.0.
- `MTL` `fa19f72` + `patches/alg19-mtl-cshake.patch`.
- `mtl-mode-ldns` `29d32aa` + `patches/alg19-ldns-19.patch`.
- `mtl-mode-nsd` `e8a1293` + `patches/alg19-nsd-19.patch`.
- `mtl-mode-unbound` `15e5744` + `patches/alg19-unbound-19.patch` and
  `patches/alg19-unbound-openssl4.patch`.

Build order: liboqs -> MTL -> ldns/NSD/Unbound, each with the matching
include/lib and rpath flags. See `docs/ALG19-AUDIT.md` and `evidence/`.

## Stock NSD wire test

Stock NSD 4.10.1 (`nsd-4.10.1.tar.gz`, SHA-256
`c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`)
built with `--disable-systemd --without-ssl` serves the independent-signer
zone with no Verisign NSD patch. Evidence:
`evidence/alg19-independent-wire-20261215/`.

## Test-zone note

Fixture zone names use `.suite.sk8scott.love.` because Unbound answers
names under `.test.` from its built-in local zone before configured
forward-zones.
