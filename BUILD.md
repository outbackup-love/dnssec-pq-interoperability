# Build and test

## Independent signer, vectors and fixtures

Requirements: Python 3.10+; OpenSSL 3.5 or newer with ML-DSA-44 (tested with
OpenSSL 3.5.3 and 4.0.4); patched NSD and Unbound only for fixture
validation, not for signing.

```sh
python3 mint/verify-vectors.py --work-dir ./work
python3 mint/verify-vectors.py mint/vectors/alg8-vectors.json --work-dir ./work
python3 mint/verify-vectors.py mint/vectors/alg13-vectors.json --work-dir ./work
python3 mint/gen-vectors.py --out-dir ./vectors-new --work-dir ./work
python3 mint/verify-vectors.py ./vectors-new/alg19-vectors.json --work-dir ./work
python3 mint/verify-vectors.py ./vectors-new/alg8-vectors.json --work-dir ./work
python3 mint/verify-vectors.py ./vectors-new/alg13-vectors.json --work-dir ./work
```

Fixture generation uses the existing deterministic test seeds:

```sh
python3 mint/gen-test-zones.py --work-dir ./work
python3 mint/gen-policy-zones.py --work-dir ./work
```

Validation needs patched NSD 4.10.1 and patched Unbound 1.21.0 with the MTL
library and liboqs:

```sh
python3 mint/validate-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work --report ./fixtures-validation.json
python3 mint/validate-policy-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work --report ./policy-validation.json
```

## Patched Verisign stack used for public lab zones

Recorded versions from the Kenzie lab:

- Fedora 45, GCC 16.2.1, system OpenSSL 4.0.4.
- liboqs 0.16.0 minimal build (`SIG_ML_DSA`, `SIG_SLH_DSA`, `SIG_FALCON`).
- `MTL` at fa19f72 (tag 1.3.2) with `patches/alg19-mtl-cshake.patch`.
- `mtl-mode-ldns` 29d32aa with `patches/alg19-ldns-19.patch`.
- `mtl-mode-nsd` e8a1293 with `patches/alg19-nsd-19.patch`.
- `mtl-mode-unbound` 15e5744 with `patches/alg19-unbound-19.patch` and
  `patches/alg19-unbound-openssl4.patch`.

Build order: liboqs -> MTL -> ldns/NSD/Unbound, each with
`CPPFLAGS=-I<prefix>/include` and
`LDFLAGS="-L<prefix>/lib64 -Wl,-rpath,<prefix>/lib64 -L<mtl>/src/.libs -Wl,-rpath,<mtl>/src/.libs"`
where needed. See `docs/ALG19-AUDIT.md` and `evidence/` for outputs.

## Stock NSD wire test

Stock NSD 4.10.1 was built from
`nsd-4.10.1.tar.gz` (SHA-256
`c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`) with
`--disable-systemd --without-ssl`; no Verisign NSD patch is in the serving
path. The independent signer zone and validation outputs are in
`evidence/alg19-independent-wire-20261215/`.

## Test-zone note

The single-algorithm fixture zone names use `.suite.sk8scott.love.` because
Unbound answers names under `.test.` from a built-in local zone before
forward-zones. Future fixture use should account for this.
