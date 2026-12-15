# Differential testing and service-authentication record coverage — 2026-12-16

## Differential checks

Command run on R710 with OpenSSL 3.5.3, cryptography 50.0.1, BIND 9.21.28
(`dnssec-verify`), patched ldns (`ldns-verify-zone`) and liboqs 0.16.0:

```sh
LD_LIBRARY_PATH=<ldns/MTL/liboqs libs> python3 tests/differential.py \
  --work-dir <scratch> \
  --report evidence/differential-20261216/differential-report.json \
  --bind-bin <bind-9.21 root> \
  --liboqs <liboqs.so.9> \
  --ldns-verify <patched ldns-verify-zone>
```

Tool hashes:
- `dnssec-verify`: sha256 `66971f60c7ac949a091e2457dc5f393206d25e5a7896f70428bd546a896be72f`
- `named-checkzone`: sha256 `db04f286d147cf0e2be2c3bd11a709f675ac9e29a13f27bbced456a15d602ceb`
- `ldns-verify-zone`: sha256 `8dd3b59e51f317bd376a0f6d9a3d69480c51c83b106f025081d4d3ded7af9d34`
- `liboqs.so.9`: sha256 `a7b5abda2271eacaec2d202dbb2c1ccbd725872b0f4d4a0b17f43cf777c00865`

Results (`differential.txt`, `differential-report.json`): **21 checks, 0 failed**
- RSA 7/8/10: cryptography verifies every RRSIG and reproduces the exact
  deterministic signature bytes from Mint.
- ECDSA 13/14: cryptography verifies every RRSIG; cryptography-generated
  signatures injected into signed zone copies pass Assay.
- Ed25519/Ed448 15/16: cryptography verifies every RRSIG and reproduces the
  exact deterministic signature bytes.
- ML-DSA-44 18: cryptography verifies every RRSIG; a cryptography-generated
  signature injected into the signed zone passes Assay; liboqs verifies every
  RRSIG independently.
- MTL 19: cryptography and liboqs verify every inner ML-DSA-44 signature over
  the signed ladder; patched ldns-verify-zone verifies the Mint alg-19 zone.
- BIND 9.21.28 `dnssec-verify` accepts every Mint vector zone for
  algorithms 7, 8, 10, 13, 14, 15, 16 and 18 (BIND does not support 19).

## Service-authentication record coverage

`tests/test-service-auth.py` signs a zone containing TLSA, SMIMEA, SSHFP,
OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP, HTTPS, SVCB and existing
CAA/MX/SRV records with Mint, verifies with Assay and verify-zonemd, checks
hand-built wire bytes for every new type, rejects 13 malformed presentations,
and runs BIND `dnssec-verify` and patched `ldns-verify-zone -ZZ`.

Result (`service-auth.txt`): **PASS 30 checks**.

Shared codec: `dns_rdata.py` is used by Mint, `assay/verify-mtl19.py` and
`assay/verify-zonemd.py`. Record-type coverage is documented in
`docs/RECORD-COVERAGE.md`.

## Fixture recheck after codec change

`mint/gen-test-zones.py` regenerated the 90 fixture zones with the shared
codec (`manifest.json` signer hash updated); patched NSD 4.10.1 + Unbound
1.21.0 validation passed **90 scenarios, 0 failed checks**
(`fixtures-recheck.txt`, `mint/fixtures/validation-report.json`).

The differential run also requires `denial_ok: true` from Assay on the
injected ECDSA/ML-DSA zones; denial-chain checks are recorded separately in
`evidence/denial-proofs-20261216/`.
