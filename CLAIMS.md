# Claims and evidence

Scope is limited to this repository and the captured lab snapshots. No
world-first, priority or production-readiness claim is made.

## Supported by this repository

- **Mint** (`mint/sign-mtl19.py`) signs algorithms 7 (RSA/SHA-1 NSEC3,
  test-only signing), 8 (RSA/SHA-256), 10 (RSA/SHA-512), 13 (ECDSA P-256),
  14 (ECDSA P-384), 15 (Ed25519), 16 (Ed448), 18 (ML-DSA-44) and 19
  (MTL-ML-DSA-44) without Verisign MTL, ldns, NSD or Unbound code. It supports
  KSK/ZSK or CSK, multi-algorithm zones, NSEC/NSEC3, `DS`/`CDS`/`CDNSKEY`,
  ZONEMD and rollover keys.
- **Assay** (`assay/verify-mtl19.py`) independently verifies every RRSIG for
  7/8/10/13/14/15/16/18/19, DS digests, NSEC/NSEC3 denial chains and type
  bitmaps, DNSKEY protocol/flags/revocation, RRSIG signer/labels/covered
  type, validity windows and strict canonical input, with `--json` results
  including `denial_ok`. `assay/verify-chain.py` verifies the chain
  from algorithm-8 root anchors to a child zone with exact DS-matched
  DNSKEY RDATA identity (Zone Key flag; SEP not required) and structured
  child JSON results. `assay/verify-zonemd.py` implements RFC 8976 SIMPLE
  SHA-384/SHA-512 and tracks the SOA apex across trailing `$ORIGIN` changes.
- **Vectors and fixtures:** `mint/vectors/alg19-vectors.json` passes 87
  checks (regeneration byte-identical); `alg7` 34, `alg8` 39, `alg10` 37
  (RFC 5702 §6.2), `alg13` 35, `alg14` 35 (RFC 6605 §6.2), `alg15` 38 and
  `alg16` 38. Symmetric fixtures cover 10 scenarios for each of
  7/8/10/13/14/15/16/18/19 (90/90 with patched NSD/Unbound); policy
  fixtures cover 11 scenarios (11/11 with `harden-algo-downgrade` on and
  off). `assay/test-verifier.py` passes 28 checks including CDS/CDNSKEY,
  new algorithm vectors, ZONEMD apex handling and NSEC/NSEC3 denial chains.
- **Wire and rollover:** Mint zones load on stock NSD 4.10.1 and validate at
  patched Unbound 1.21.0. The lab rollover trial has 16/16 passing stages,
  the live `.polkadot` drill 8/8 with rollback/restore, cached-Unbound
  recovery 9/9, and public `rollover19.sk8scott.love` cycle S0–S5 5/5.
- **Public test zones:** 25 `sk8scott.love` zones (10 valid, 15
  failure/policy) publish RFC 8976 ZONEMD SHA-384/SHA-512. Resolver matrix
  covers seven resolvers; patched Unbound returns `ad` on all ten valid
  zones and `SERVFAIL` on all fifteen failure/policy zones.
- **Patches:** `patches/alg19-mtl-cshake.patch` replaces the upstream SHAKE
  placeholder with SP 800-185 cSHAKE128/256; upstream `mtltest` passes
  91 checks. Remaining patches rename algorithm 19, remove condensed
  signing/serving, and fix the OpenSSL 4 build. Evidence:
  `evidence/alg19-cshake-review-20261215/`,
  `evidence/alg19-audit-20261214/`.
- **CDS/CDNSKEY:** Mint and Assay support types 59/60. Evidence:
  `evidence/cds-cdnskey-20261215/`.
- **Record coverage and differential:** shared `dns_rdata.py` supports TLSA,
  SMIMEA, SSHFP, OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP and
  HTTPS/SVCB alongside existing types; service-auth signed-zone checks pass
  30 checks, and differential checks pass 21 checks against cryptography,
  BIND 9.21.28, liboqs and patched ldns. Evidence:
  `evidence/differential-20261216/`, `docs/RECORD-COVERAGE.md`.
- **New algorithms (2026-12-16):** Mint and Assay support 7/10/14/15/16;
  vectors, 90 fixture scenarios and regression checks pass. Evidence:
  `evidence/algorithm-support-20261216/` and `docs/ALGORITHMS.md`.

## Not claimed

- No independent recursive resolver or independent production signer.
- No production readiness, third-party audit or priority claim.
- Algorithm 19 is an Internet-Draft code point, not an RFC or WG-adopted
  standard.
- Public resolvers without algorithm 19 do not validate algorithm-19-only
  zones; patched Unbound is the lab validator.
- Public zone snapshots are not a global DNSSEC deployment census.
