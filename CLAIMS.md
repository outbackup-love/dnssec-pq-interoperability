# Claims and evidence

Written 2026-12-15. Scope is limited to the material in this repository and
the lab snapshots cited. No world-first or priority claim is made.

## Supported by this repository

- Algorithm 8 (RSA/SHA-256) signing and verification are implemented in
  `mint/sign-mtl19.py` and `assay/verify-mtl19.py` without Verisign MTL,
  ldns, NSD or Unbound code: RFC 3110 DNSKEY parsing/encoding, RFC 5702
  RSASSA-PKCS1-v1_5/SHA-256 signatures, key tags and SHA-256 DS digests.
  `mint/vectors/alg8-vectors.json` passes 39 checks including the RFC 5702
  §6.1 published example; `mint/fixtures/alg8/` covers 10 failure
  scenarios.
  - Evidence: `mint/vectors/alg8-vectors.json`, `mint/fixtures/alg8/`,
    `mint/fixtures/validation-report.json`, `docs/ALGORITHMS.md`.
- Algorithm 13 (ECDSA P-256/SHA-256) vectors pass 35 checks including the
  RFC 6605 §6.1 published example; `mint/fixtures/alg13/` covers 10 failure
  scenarios; the combined 8/13/18/19 fixture run passes 40/40.
  - Evidence: `mint/vectors/alg13-vectors.json`, `mint/fixtures/alg13/`,
    `mint/fixtures/validation-report.json`.
- An independent algorithm 19 (MTL-ML-DSA-44) signer is implemented in
  `mint/sign-mtl19.py` without Verisign MTL, ldns, NSD or Unbound
  code. It uses Python cSHAKE128 and OpenSSL ML-DSA-44, implements the
  draft-kaizer-05 full `0x01` format, and also signs algorithms 8, 13 and 18
  and mixed-algorithm zones.
  - Evidence: `docs/ALG19-INDEPENDENT-SIGNER-2026-12-15.md`,
    `docs/ALG19-MULTI-ALG-2026-12-15.md`,
    `evidence/alg19-independent-signer-20261215/`.
- The independent signer's zone is served unchanged by stock NSD 4.10.1 and
  validated by patched Unbound 1.21.0, returning `ad` and logging
  `MTL signature (19) - Full Signature Verification SUCCESS!`.
  - Evidence: `evidence/alg19-independent-wire-20261215/`,
    `docs/ALG19-STOCK-NSD-WIRE-2026-12-15.md`.
- Deterministic algorithm 18/19 known-answer vectors cover cSHAKE128,
  leaf/internal hashes, Merkle tree paths, signed ladders, inner/full
  signatures, DNSKEY and DS. `mint/verify-vectors.py` reports
  `PASS 87 checks`; regeneration is byte-identical.
  - Evidence: `mint/vectors/`, `evidence/alg19-independent-signer-20261215/`.
- Symmetric algorithm 8/13/18/19 failure fixtures cover 10 scenarios per
  algorithm; patched NSD/Unbound validation: 40 scenarios, 0 failed checks.
  - Evidence: `mint/fixtures/`, `mint/fixtures/validation-report.json`.
- Mixed-algorithm policy fixtures cover 11 scenarios; patched Unbound
  validation: 11 scenarios, 0 failed checks with `harden-algo-downgrade` on
  and off.
  - Evidence: `mint/policy-fixtures/`,
    `mint/policy-fixtures/validation-report.json`.
- Assay modes: `--verify-present`, `--require-algorithms 8,13,18,19`,
  `--at-time`, `--require-dnskey-signers ALG:TAG[:RDATA_SHA256]`, exact
  DS-matched DNSKEY RDATA identity through the chain verifier, separate
  CHAIN/CRYPTO/COVERAGE status lines (DENIAL and ZONEMD marked NOT_CHECKED
  by the chain verifier), DNSKEY protocol/Zone Key/revoked/signer/label
  checks, and strict canonical zone input that rejects malformed or
  unsupported lines; `verify-vectors.py` refuses `-O`; EC key loading checks
  the P-256 curve OID. Evidence: `evidence/verifier-fixes-20261215/`,
  `evidence/verifier-trust-hardening-20261215/`.
- All 25 public `sk8scott.love` test zones publish RFC 8976 ZONEMD for
  SIMPLE SHA-384 (hash 1) and SHA-512 (hash 2), signed by the zone ZSKs;
  Mint, Assay and independent `verify-zonemd.py` support the same records
  and the verifier passes RFC 8976 Appendix A.1–A.3. Evidence:
  `evidence/alg19-zonemd-20261215/`,
  `evidence/alg19-public-fixtures-zonemd-20261215/`,
  `docs/ALG19-ZONEMD-20261215.md`.
- The Assay (`assay/verify-mtl19.py`, `assay/verify-chain.py`) checks every
  RRSIG in a zone for algorithms 8, 13, 18 and 19 using OpenSSL and its own
  cSHAKE128/Merkle path implementation, and `verify-chain.py` verifies the
  chain from algorithm-8 root anchors to the child zone.
  - Evidence: `assay/`, `evidence/alg19-audit-20261214/`.
- Patch audit records the Verisign fork changes: MTL cSHAKE128
  implementation (revised 2026-12-15: bounds-safe streaming sponge,
  multi-block bytepad, empty-customization SHAKE case, cSHAKE KAT tests,
  regenerated upstream test vectors; upstream `mtltest` 91/91), algorithm 19
  constants, full-only ldns signing, NSD packet-encoding removal of condensed
  conversion, Unbound validation table and OpenSSL 4 accessor fix. The
  `ldns-verify-zone` ladder-cache observation is also recorded.
  - Evidence: `patches/`, `docs/ALG19-AUDIT.md`,
    `docs/ALG19-CSHAKE-REVIEW-2026-12-15.md`,
    `evidence/alg19-audit-20261214/`,
    `evidence/alg19-cshake-review-20261215/`.

## Not claimed

- No independent recursive resolver implementation.
- No production readiness, production deployment or third-party audit.
- No claim that algorithm 19 is an RFC or WG-adopted; it is an
  Internet-Draft and IANA assigned code point 19 on 2026-12-03.
- No claim that public resolvers validate algorithm 19; the patched Unbound
  validator is the algorithm-19 test resolver.
- No claim that the public test zones listed in snapshots are a complete
  registry or global deployment record.
- No claim of priority or "first". Wording in this repository is limited to
  "no earlier example found in the sources checked on the stated date".
- No production private keys; all key seeds and RSA/P-256 keys in
  generator material are clearly labelled test-only public material.
