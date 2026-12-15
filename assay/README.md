# Assay — offline DNSSEC verifier

Independent offline verifiers for the Mint outputs. No Verisign MTL, ldns,
NSD or Unbound code; OpenSSL handles RSA, ECDSA and ML-DSA-44, while
cSHAKE128 and the MTL Merkle path are implemented in Python.

- `verify-mtl19.py` — verifies every RRSIG for algorithms 7, 8, 10, 13,
  14, 15, 16, 18 and 19 in a signed zone and checks DS digests (including
  `DS`/`CDS`/`CDNSKEY` RDATA). RDATA parsing and wire encoding cover A, NS,
  CNAME, SOA, HINFO, PTR, MX, TXT, RP, AAAA, SRV, NAPTR, CERT, DNAME, DS,
  SSHFP, RRSIG, NSEC, DNSKEY, NSEC3, NSEC3PARAM, TLSA, SMIMEA, CDS, CDNSKEY,
  OPENPGPKEY, ZONEMD, SVCB, HTTPS, URI and CAA via shared `dns_rdata.py`. Usage:
  `python3 verify-mtl19.py <signed-zone> [expected-ds-sha256]`.
  - Enforces DNSKEY protocol 3, Zone Key flag, revoked-key exclusion,
    RRSIG signer, Labels, covered type and validity window.
  - `--require-dnskey-signers ALG:TAG[:RDATA_SHA256]` binds a signer to its
    exact DNSKEY RDATA SHA-256 identity; every listed key must sign the
    DNSKEY RRset (ALL policy).
  - `--require-algorithms` and `--verify-present` control completeness.
  - Verifies NSEC/NSEC3 denial chains: NSEC circular owner order and type
    bitmaps; NSEC3PARAM/hash/iteration/salt consistency, name-to-hash coverage,
    hash chain order and type bitmaps. `DENIAL` is `PASS`, `FAIL`, or
    `NOT_CHECKED` when no NSEC/NSEC3 is present.
  - Output separates `CRYPTO`, `COVERAGE` and `DENIAL`; `CHAIN` and `ZONEMD`
    are reported as `NOT_CHECKED`. `--json` appends a JSON result object with
    `crypto_ok`, `coverage_ok`, `ds_ok`, `dnskey_signers_ok`, `denial_ok`, `ok`.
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
  zone, preserving exact DS-matched DNSKEY RDATA identity, requiring the
  Zone Key flag on a DS-matched DNSKEY (SEP is not required), passing
  `--require-algorithms` and `--json` to the child verifier, parsing the
  structured child result and reporting `CHAIN`, `CRYPTO`, `COVERAGE`,
  `DENIAL NOT_CHECKED` and `ZONEMD NOT_CHECKED`; `--json` outputs a
  structured chain result.
- `test-verifier.py` — 28 offline checks: key-id binding, strict parser
  rejection (including malformed `CDS`/`CDNSKEY`), DNSKEY/RRSIG checks,
  coverage, CDS/CDNSKEY round-trip and corrupt-signature rejection, new
  algorithm vectors with JSON results, ZONEMD trailing `$ORIGIN` apex
  handling, and NSEC/NSEC3 denial chains with tamper rejection.
- `../tests/test-service-auth.py` — service-authentication record signed-zone
  and wire tests (30 checks). `../tests/differential.py` — differential
  checks against cryptography, BIND, liboqs and patched ldns (21 checks in
  `evidence/differential-20261216/`).

Usage examples are in `../README.md` and `../BUILD.md`.
