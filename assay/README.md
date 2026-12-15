# Assay — offline DNSSEC verifier

Independent offline verifiers for the Mint outputs. No Verisign MTL, ldns,
NSD or Unbound code; OpenSSL handles RSA, ECDSA and ML-DSA-44, while
cSHAKE128 and the MTL Merkle path are implemented in Python.

- `verify-mtl19.py` — verifies every RRSIG for algorithms 8, 13, 18 and 19
  in a signed zone and checks DS digests (including `DS`/`CDS`/`CDNSKEY`
  RDATA). Usage:
  `python3 verify-mtl19.py <signed-zone> [expected-ds-sha256]`.
  - Enforces DNSKEY protocol 3, Zone Key flag, revoked-key exclusion,
    RRSIG signer, Labels, covered type and validity window.
  - `--require-dnskey-signers ALG:TAG[:RDATA_SHA256]` binds a signer to its
    exact DNSKEY RDATA SHA-256 identity.
  - `--require-algorithms` and `--verify-present` control completeness.
  - Output separates `CRYPTO` and `COVERAGE`; `CHAIN`, `DENIAL` and `ZONEMD`
    are reported as `NOT_CHECKED`.
  - Input is canonical presentation: one absolute-owner RR per line with
    explicit TTL, class `IN`, supported type and RDATA; blank lines and `;`
    comments are allowed. Directives, relative/omitted owners, multiline
    records, unknown types and malformed lines fail explicitly with file
    and line.
- `verify-zonemd.py` — RFC 8976 SIMPLE ZONEMD verifier for SHA-384 (1) and
  SHA-512 (2), checking canonical ordering, apex ZONEMD/RRSIG exclusion,
  SOA serial, digest length, duplicates and digests. Usage:
  `python3 verify-zonemd.py [--require-all] <signed-zone>`.
- `verify-chain.py` — verifies root anchors through parent zones to a child
  zone, preserving exact DS-matched DNSKEY RDATA identity, passing
  `--require-algorithms` to the child verifier and reporting `CHAIN`,
  `CRYPTO`, `COVERAGE`, `DENIAL NOT_CHECKED` and `ZONEMD NOT_CHECKED`.
- `test-verifier.py` — 17 offline checks: key-id binding, strict parser
  rejection (including malformed `CDS`/`CDNSKEY`), DNSKEY/RRSIG checks,
  coverage, CDS/CDNSKEY round-trip and corrupt-signature rejection.

Usage examples are in `../README.md` and `../BUILD.md`.
