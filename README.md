# DNSSEC post-quantum interoperability — algorithms 8, 13, 18 and 19

[![CI](https://github.com/outbackup-love/dnssec-pq-interoperability/actions/workflows/ci.yml/badge.svg)](https://github.com/outbackup-love/dnssec-pq-interoperability/actions/workflows/ci.yml)

Lab material for DNSSEC algorithm 8 (RSA/SHA-256), algorithm 13 (ECDSA
P-256), algorithm 18 (ML-DSA-44), algorithm 19 (MTL-ML-DSA-44),
deterministic known-answer vectors, failure fixtures and mixed-algorithm
policy fixtures. The broader algorithm roadmap is in `docs/ALGORITHMS.md`.

No production keys, credentials or customer data are in this repository.
Test-only key seeds and RSA/P-256 keys in `mint/test_rsa_keys.py` and
`mint/test_ec_keys.py` are public test material; they are not for production
use.

## Contents

- `mint/` — the Mint: standalone Python signer for algorithms 8/13/18/19
  (`sign-mtl19.py`), deterministic vectors (`vectors/`), symmetric algorithm
  8/13/18/19 failure fixtures (`fixtures/`), mixed algorithm policy fixtures
  (`policy-fixtures/`), rollover staged fixtures (`rollover-lab/`), live/lab
  rollover and recovery scripts (`rollover/`), generators and validators.
  Details in `mint/README.md`, `mint/vectors/README.md`,
  `mint/fixtures/README.md`, `mint/policy-fixtures/README.md`.
- `patches/` — patches for Verisign MTL/ldns/NSD/Unbound used in the lab
  public test zones: the cSHAKE128 patch for `mtl_hash.c` (draft-05 §5.2),
  algorithm 19 constants, full-only signing/serving, OpenSSL 4 build fix.
- `assay/` — the Assay: offline verifiers `verify-mtl19.py` (checks every
  RRSIG for 8/13/18/19 and DS digests), `verify-zonemd.py` (RFC 8976 ZONEMD
  SIMPLE SHA-384/SHA-512), `verify-chain.py` (root trust anchor through
  parent zones), plus root anchors.
- `evidence/` — public-only snapshots: Mint signer evidence,
  stock-NSD wire test, patch and Assay audit, and public test-zone captures.
- `docs/` — lab notes, claim wording, timeline and build notes; algorithm
  registry status, target set and roadmap in `docs/ALGORITHMS.md`.
- `LICENSE`, `LICENSES/` — BSD 3-Clause for original work; upstream licence
  texts and notices for the Verisign-fork patches.

## Status

- Algorithm 8 (RSA/SHA-256): Mint and Assay support RFC 3110 DNSKEY
  encoding, RFC 5702 RSASSA-PKCS1-v1_5 signatures, key tags and SHA-256 DS
  digests. Evidence: `mint/vectors/alg8-vectors.json` (39 checks including
  the RFC 5702 §6.1 example), `mint/fixtures/alg8/` (10 scenarios) and
  `docs/ALGORITHMS.md`.
- Algorithm 13 (ECDSA P-256/SHA-256): deterministic/RFC 6605 vectors
  (`mint/vectors/alg13-vectors.json`, 35 checks including the RFC 6605 §6.1
  example), symmetric failure fixtures (`mint/fixtures/alg13/`, 10
  scenarios) and mixed-algorithm policy fixtures.
- CDS/CDNSKEY: Mint accepts `DS`, `CDS` (type 59) and `CDNSKEY` (type 60)
  records, emits them in NSEC/NSEC3 bitmaps, signs their RRsets, and Assay
  verifies the signatures and RDATA in `verify-mtl19.py` and
  `verify-zonemd.py`. Evidence: `evidence/cds-cdnskey-20261215/`.
- Assay trust hardening: exact DS-matched DNSKEY RDATA identity is preserved
  through `--require-dnskey-signers ALG:TAG:RDATA_SHA256` and the chain
  verifier; DNSKEY protocol, Zone Key flag, revoked-key, signer-name, label
  and covered-type checks are enforced; the zone parser rejects malformed or
  unsupported lines instead of skipping them; chain output separates CHAIN,
  CRYPTO and COVERAGE results and passes `--require-algorithms` to the child
  verifier. Evidence: `evidence/verifier-trust-hardening-20261215/`.
- The Mint (independent signer) produces algorithm 18 and 19 zones, serves
  them unchanged through stock NSD 4.10.1, and validates at patched Unbound
  1.21.0 with `MTL signature (19) - Full Signature Verification SUCCESS!`.
- Deterministic vectors: `mint/verify-vectors.py` checks 87 items
  (cSHAKE128, leaf/internal hashes, Merkle paths, signed ladders, full
  signatures, DNSKEY and DS for algorithms 18 and 19), 39 items for
  algorithm 8 and 35 items for algorithm 13.
- Symmetric single-algorithm fixtures: 40 scenarios (10 each for 8, 13, 18
  and 19), validated with patched NSD/Unbound: 40 scenarios, 0 failed checks.
- Mixed policy fixtures: 11 scenarios (13+18, 13+19, 18+19, 13+18+19 and
  downgrade/upgrade pairs), validated with patched Unbound in harden on/off
  modes: 11 scenarios, 0 failed checks.
- Public test-zone snapshots are in `evidence/`; live zone names and records
  are noted in `docs/ALG19-TEST-ZONES.md` and were changing during December
  2026.
- RFC 8976 ZONEMD added 2026-12-15 to all 25 public zones with SIMPLE scheme
  hash `1` SHA-384 and hash `2` SHA-512, signed by the zone ZSK(s); the Mint
  supports `--zonemd sha384|sha512` and the Assay has independent
  `assay/verify-zonemd.py`, checked against RFC 8976 Appendix A.1–A.3.
  Evidence: `evidence/alg19-zonemd-20261215/` and
  `evidence/alg19-public-fixtures-zonemd-20261215/`.
- Public resolver matrix refresh 2026-12-15:
  `evidence/alg19-resolver-matrix-20261215-refresh/` covers 25 public zones
  (10 valid, 15 failure or policy) at the authoritative server, patched
  Unbound 1.21.0, Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9 9.9.9.9, stock
  BIND 9.21.28 and stock Unbound 1.21.0. Stock BIND validates algorithm 18
  and 13; stock Unbound validates algorithm 13; patched Unbound returns `ad`
  on all ten valid zones and `SERVFAIL` on all fifteen failure or policy
  zones. Earlier snapshot: `evidence/alg19-resolver-matrix-20261215/` (20
  zones, five resolvers). Script: `mint/resolver-matrix.py`.
- Rollover lab 2026-12-15: 16/16 stages PASS (ZSK pre-publish/activate/retire,
  KSK pre-publish/double-DS/activate/retire, negative controls), plus a
  six-stage fixture rehearsal. Evidence:
  `evidence/alg19-rollover-lab-20261215/`.
- Live `.polkadot` drill 2026-12-15: 8/8 stages PASS including rollback to S4,
  restore to S5, monitoring, and old-key retention; independent cached-Unbound
  recovery probe: 9/9 checks. Evidence:
  `evidence/alg19-polkadot-rollover-20261215/`,
  `evidence/alg19-cached-unbound-recovery-20261215/`.
- Public `rollover19.sk8scott.love` cycle S0–S5 completed 2026-12-15:
  5/5 stages PASS with 330 s waits. Final DNSKEY tags `22027` (K2 KSK) and
  `33421` (Z1 ZSK); DS2 tag `22027` at Porkbun (id `611418125`); DS1 tag
  `12597` id `611414900` deleted; patched Unbound `ad`; public resolvers
  without alg 19 return NOERROR without `ad`. K1 retained for rollback.
  Evidence: `evidence/alg19-rollover19-public-20261215/` and
  `evidence/alg19-rollover19-cycle-20261215/`.
- Legacy `cccp.sk8scott.love` retired 2026-12-15; `cccp19.sk8scott.love` is
  the deliberately broken algorithm-19 control. Evidence:
  `evidence/alg19-cccp-cutover-20261215/`.
- Release `v0.2.0` (2026-12-15): block utilities renamed to `mint/` (the
  Mint) and `assay/` (the Assay). `.github/workflows/ci.yml` runs the
  deterministic vectors, signer and verifier regression checks with OpenSSL
  3.5.3.

## Limits

- Algorithms 18 and 19 are Internet-Drafts; IANA algorithm 19 is referenced
  by draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05, which is an individual draft.
- Current supported algorithms: 8, 13, 18, 19. Target set: 7, 8, 10,
  13–19, 23; algorithm 17 is last. See `docs/ALGORITHMS.md`.
- `patches/alg19-mtl-cshake.patch` revised 2026-12-15: the upstream SHAKE
  placeholder is replaced with SP 800-185 cSHAKE128/256 for `MTLLEAF` and
  `MTLINT`; upstream `mtltest` passes 91 checks with regenerated cSHAKE test
  vectors and added known-answer tests. See
  `docs/ALG19-CSHAKE-REVIEW-2026-12-15.md`.
- The public test zones on Kenzie use patched Verisign forks; the Mint
  (independent signer) is newer lab work and is not deployed on the public
  zones from this repository snapshot.
- No world-first or priority claim is made here. Independent third-party
  verification is pending.
- Original code and evidence are BSD 3-Clause. Patches under `patches/`
  retain their upstream terms: Verisign MTL Clear BSD and
  ldns/NSD/Unbound BSD 3-Clause. See `LICENSE` and `LICENSES/`.
- Raw evidence logs, configs and scripts keep their original lab paths
  (for example `/opt/alg19` or `/home/...`); they are included as captured
  evidence. Use the portable commands under `mint/` and `assay/` for new
  runs.

## Quick checks

```sh
python3 mint/verify-vectors.py --work-dir ./work
python3 mint/verify-vectors.py mint/vectors/alg8-vectors.json --work-dir ./work
python3 assay/verify-mtl19.py mint/vectors/vector.test.alg8.signed \
  --at-time 20261220000000 --require-algorithms 8
python3 assay/verify-mtl19.py mint/vectors/vector.test.alg19.signed \
  --at-time 20261220000000 --require-algorithms 19
python3 mint/gen-vectors.py --out-dir ./vectors-new --work-dir ./work
# Fixture validation needs patched NSD/Unbound builds:
python3 mint/validate-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work --report ./fixtures-report.json
python3 mint/validate-policy-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work --report ./policy-report.json
```

See `CLAIMS.md`, `TIMELINE.md` and `BUILD.md`.
