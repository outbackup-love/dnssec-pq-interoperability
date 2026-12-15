# DNSSEC post-quantum interoperability — algorithms 7, 8, 10, 13–16, 18 and 19

[![CI](https://github.com/outbackup-love/dnssec-pq-interoperability/actions/workflows/ci.yml/badge.svg)](https://github.com/outbackup-love/dnssec-pq-interoperability/actions/workflows/ci.yml)

Lab material for DNSSEC algorithms 7 (RSA/SHA-1 NSEC3), 8 (RSA/SHA-256),
10 (RSA/SHA-512), 13 (ECDSA P-256), 14 (ECDSA P-384), 15 (Ed25519),
16 (Ed448), 18 (ML-DSA-44) and 19 (MTL-ML-DSA-44): independent signer,
offline verifiers, deterministic vectors, failure/policy fixtures, rollover
tooling and public test-zone evidence.

No production keys, credentials or customer data are in this repository.
Test-only seeds and keys in `mint/test_rsa_keys.py` and
`mint/test_ec_keys.py` are public test material; do not use them for real
zones.

## Contents

- `mint/` — standalone Python signer (`sign-mtl19.py`), vectors, symmetric
  failure fixtures, mixed-algorithm policy fixtures, rollover fixtures and
  live/lab controllers. See `mint/README.md`.
- `dns_rdata.py` — shared canonical RDATA wire codec for Mint, Assay and
  ZONEMD, covering DNSSEC and service-authentication records.
- `assay/` — offline verifiers `verify-mtl19.py`, `verify-chain.py` and
  `verify-zonemd.py`, plus regression tests and root anchors.
- `tests/` — service-authentication record tests and `differential.py`
  comparisons against cryptography, BIND, liboqs and patched ldns.
- `patches/` — Verisign MTL/ldns/NSD/Unbound patches used for the public
  lab zones: cSHAKE128 for draft-05, algorithm 19 constants, full-only
  signing/serving and the OpenSSL 4 build fix.
- `docs/` — algorithm roadmap, patch audit, public test zones, ZONEMD and
  rollover notes.
- `evidence/` — public snapshots with signed zones, queries, logs, reports
  and SHA-256 manifests. No private keys.
- `LICENSE`, `LICENSES/` — BSD 3-Clause for original work; upstream licences
  and notices for patched projects.

## Status

- **Mint and Assay:** algorithms 7, 8, 10, 13, 14, 15, 16, 18 and 19;
  `DS` (43), `CDS` (59) and `CDNSKEY` (60) RRsets; NSEC/NSEC3; ZONEMD
  SHA-384/SHA-512; mixed algorithm zones; rollover states. Algorithm 7
  signing is test-only (RFC 9904 Use Sign MUST NOT).
- **Tests:** vector checks 87 for algorithms 18/19, 34 for 7, 39 for 8,
  37 for 10, 35 for 13, 35 for 14 and 38 each for 15/16; 90 symmetric
  fixture scenarios (10 each for 7/8/10/13/14/15/16/18/19); 11 mixed policy
  scenarios; `assay/test-verifier.py` runs 28 checks including CDS/CDNSKEY
  round-trip, new algorithms, JSON result, ZONEMD apex handling and denial
  chains; `tests/test-service-auth.py` passes 30 checks.
- **Assay:** verifies every RRSIG for 7/8/10/13/14/15/16/18/19, DS
  digests and the chain from root anchors; verifies NSEC/NSEC3 denial chains
  and bitmaps; enforces DNSKEY/RRSIG semantics; strict canonical zone parsing;
  separate `CHAIN`, `CRYPTO`, `COVERAGE` and `DENIAL` status lines; `--json`
  structured results; DS matching without SEP flag requirement.
- **Wire validation:** Mint zones are served by stock NSD 4.10.1 and
  validated by patched Unbound 1.21.0 with
  `MTL signature (19) - Full Signature Verification SUCCESS!`.
- **Rollover:** 16/16 loopback lab stages, 8/8 live `.polkadot` stages with
  rollback/restore, 9/9 cached-Unbound recovery checks, and public
  `rollover19.sk8scott.love` cycle S0–S5 (5/5 stages PASS). Final public
  tags: K2 `22027`, Z1 `33421`; DS2 `22027`; K1 `12597` retired and
  retained for rollback.
- **Public zones:** 25 `sk8scott.love` test zones (10 valid, 15
  failure/policy) with RFC 8976 ZONEMD SHA-384/SHA-512; `cccp19` is the
  corrupted-RRSIG control. Resolver matrix covers seven resolvers.
  Details: `docs/ALG19-TEST-ZONES.md` and
  `evidence/alg19-resolver-matrix-20261215-refresh/`.
- **CDS/CDNSKEY:** public offline evidence in
  `evidence/cds-cdnskey-20261215/`.
- **Record coverage and differential testing:** shared `dns_rdata.py` covers
  TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP,
  HTTPS/SVCB and existing DNSSEC records. `tests/test-service-auth.py` passes
  30 checks; `tests/differential.py` passes 21 checks against cryptography,
  BIND 9.21.28, liboqs and patched ldns. Evidence:
  `evidence/differential-20261216/`; coverage: `docs/RECORD-COVERAGE.md`.

## Limits

- Algorithms 18 and 19 are Internet-Draft code points (`MAY` sign/validate
  in the IANA registry); algorithm 19 follows
  `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05`.
- Public test zones use the patched Verisign fork; the Mint is the
  independent signer. Current supported set: 7, 8, 10, 13, 14, 15, 16,
  18, 19. Target set: 7, 8, 10, 13–19, 23; remaining 17 and 23. See
  `docs/ALGORITHMS.md`.
- The Mint is a lab signer, not an HSM or production signer. Patched
  Verisign forks are POC code.
- No priority or third-party audit claim is made; see `CLAIMS.md`.
- Raw evidence logs and configs keep their captured lab paths; portable
  commands live under `mint/` and `assay/`.

## Quick checks

```sh
python3 mint/verify-vectors.py --work-dir ./work
for alg in 7 8 10 13 14 15 16; do
  python3 mint/verify-vectors.py "mint/vectors/alg${alg}-vectors.json" --work-dir ./work
done
python3 assay/test-verifier.py --work-dir ./work/assay-tests
python3 tests/test-service-auth.py --work-dir ./work/service-auth
python3 assay/verify-mtl19.py mint/vectors/vector.test.alg8.signed \
  --at-time 20261220000000 --require-algorithms 8
python3 assay/verify-mtl19.py mint/vectors/vector.test.alg19.signed \
  --at-time 20261220000000 --require-algorithms 19
python3 mint/gen-vectors.py --out-dir ./vectors-new --work-dir ./work
```

Fixture validation needs patched NSD/Unbound builds; see `BUILD.md`.
See also `CLAIMS.md`, `docs/ALGORITHMS.md` and `docs/ALG19-AUDIT.md`.
