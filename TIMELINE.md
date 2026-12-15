# Timeline

Key milestones (2026 UTC). Commit history has the detailed changes.

- **2026-08-10** — IANA assigns DNSSEC algorithm 18 (ML-DSA-44).
- **2026-11-19** — `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` published.
- **2026-12-03** — IANA assigns algorithm 19 (MTL-ML-DSA-44).
- **2026-12-14** — Patched Verisign stack, independent verifier, cSHAKE
  correction and public `sk8scott.love` test zones published in the lab.
- **2026-12-15** — Mint signer, vectors, fixtures, Assay hardening, ZONEMD,
  rollover tooling and public `rollover19` cycle added; block utilities
  renamed to `mint/` and `assay/` (release `v0.2.0`).
- **2026-12-15** — CDS/CDNSKEY record support added to Mint and Assay.
- **2026-12-16** — Mint and Assay add algorithms 7, 10, 14, 15 and 16:
  RSA/SHA-1 NSEC3 (test-only signing), RSA/SHA-512, ECDSA P-384/SHA-384,
  Ed25519 and Ed448. New vectors including RFC 5702 §6.2 and RFC 6605 §6.2,
  90 fixture scenarios pass with patched NSD/Unbound, and Assay adds JSON
  results plus the external-review fixes (DNSKEY signer help text, DS match
  without SEP requirement, ZONEMD apex tracking). Evidence:
  `evidence/algorithm-support-20261216/`.
- **2026-12-16** — Shared RDATA codec `dns_rdata.py` adds TLSA, SMIMEA, SSHFP,
  OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP and SVCB/HTTPS to Mint,
  Assay and ZONEMD; 30 service-auth checks pass. Differential suite passes
  21 checks against cryptography, liboqs, BIND 9.21.28 and patched ldns.
  Evidence: `evidence/differential-20261216/`;
  coverage: `docs/RECORD-COVERAGE.md`.
- **2026-12-16** — Assay denial-proof validation for NSEC and NSEC3 chains
  (`DENIAL PASS/FAIL`, JSON `denial_ok`); chain verifier consumes structured
  denial status; test-verifier 28 checks. Lab CDS/CDNSKEY algorithm
  transitions on `nineteen.polkadot` (19 -> 13+19 -> 13 -> 19) complete
  through Namingo hold-down, parent updates and resolver checks; baseline
  restored.
