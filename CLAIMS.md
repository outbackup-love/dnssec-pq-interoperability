# Claims and evidence

Written 2026-12-15. Scope is limited to the material in this repository and
the lab snapshots cited. No world-first or priority claim is made.

## Supported by this repository

- An independent algorithm 19 (MTL-ML-DSA-44) signer is implemented in
  `independent/sign-mtl19.py` without Verisign MTL, ldns, NSD or Unbound
  code. It uses Python cSHAKE128 and OpenSSL ML-DSA-44, implements the
  draft-kaizer-05 full `0x01` format, and also signs algorithms 13 and 18 and
  mixed-algorithm zones.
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
  signatures, DNSKEY and DS. `independent/verify-vectors.py` reports
  `PASS 87 checks`; regeneration is byte-identical.
  - Evidence: `independent/vectors/`, `evidence/alg19-independent-signer-20261215/`.
- Symmetric algorithm 18/19 failure fixtures cover 10 scenarios per
  algorithm; patched Unbound validation: 20 scenarios, 0 failed checks.
  - Evidence: `independent/fixtures/`, `independent/fixtures/validation-report.json`.
- Mixed-algorithm policy fixtures cover 11 scenarios; patched Unbound
  validation: 11 scenarios, 0 failed checks with `harden-algo-downgrade` on
  and off.
  - Evidence: `independent/policy-fixtures/`,
    `independent/policy-fixtures/validation-report.json`.
- Verifier modes: `--verify-present`, `--require-algorithms 13,18,19`,
  `--at-time`, `--require-dnskey-signers`, plus strict DS-matched DNSKEY
  signer enforcement in `verify-chain.py`; `verify-vectors.py` refuses `-O`;
  EC key loading checks the P-256 curve OID. Evidence:
  `evidence/verifier-fixes-20261215/`.
- Verifier code checks every RRSIG in a zone for algorithms 13, 18 and 19
  using OpenSSL and its own cSHAKE128/Merkle path implementation, and
  `verify-chain.py` verifies the chain from root anchors to the child zone.
  - Evidence: `verifier/`, `evidence/alg19-audit-20261214/`.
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
- No private keys; all key seeds in generators are clearly test-only.
