# Assay — offline DNSSEC verifier

The Assay is the offline verifier for this repository. The Mint produces
zones and fixtures; the Assay checks every signature and trust chain.

- `verify-mtl19.py` — verifies every RRSIG (including ZONEMD RRSIGs) in a
  signed zone for algorithms
  8 (RSA/SHA-256 via OpenSSL, RFC 3110 DNSKEY parsing), 13 (ECDSA P-256),
  18 (ML-DSA-44) and 19 (Python cSHAKE128 + Merkle path + ML-DSA-44).
  Parses and verifies `DS` (43), `CDS` (59) and `CDNSKEY` (60) RRsets and
  checks DS digests. Usage:
  `python3 verify-mtl19.py <signed-zone> [expected-ds-sha256]`.
  - Enforces RRSIG/DNSKEY preliminary checks: DNSKEY protocol 3, Zone Key
    flag, revoked-key exclusion, RRSIG signer equal to the signed zone,
    Labels matching the owner (including wildcard owners), covered type
    matching the RRset, and RRSIG validity window.
  - `--require-dnskey-signers ALG:TAG[:RDATA_SHA256]` accepts an exact
    DNSKEY RDATA SHA-256 identity; the three-field form is required for
    trust binding.
  - Output separates `CRYPTO` and `COVERAGE` results; `CHAIN`, `DENIAL` and
    `ZONEMD` are reported as `NOT_CHECKED` by this standalone zone verifier.
  - Input is a documented canonical presentation: one absolute-owner RR per
    line, explicit TTL, class `IN`, supported type; blank/`;` comment lines
    are allowed. Directives, relative/omitted owners, multiline/parenthesized
    records, unknown types and malformed lines fail explicitly; input is
    never silently skipped.
- `verify-zonemd.py` — independent RFC 8976 ZONEMD verifier for the SIMPLE
  scheme with SHA-384 (hash 1) and SHA-512 (hash 2); checks canonical wire
  ordering, apex ZONEMD and RRSIG exclusion, SOA serial, digest length,
  duplicate tuples and recomputed digests. Usage:
  `python3 verify-zonemd.py [--require-all] <signed-zone>`.
- `verify-chain.py` — starts from `root-anchors.txt` and verifies the chain
  from the root trust anchor through parent zones to a child zone. Root and
  parent verification supports RSA/SHA-256 (8) and ECDSA P-256 (13); child
  verification accepts 8/13/18/19 through `verify-mtl19.py`. Preserves the
  exact DS-matched DNSKEY RDATA/key-id through DNSKEY authentication and
  child verification, and invokes the child verifier with
  `--require-algorithms` (unless overridden) and exact
  `--require-dnskey-signers`. Reports `CHAIN`, `CRYPTO`, `COVERAGE`,
  `DENIAL NOT_CHECKED` and `ZONEMD NOT_CHECKED` separately.
- `test-verifier.py` — offline regression checks for exact key-id binding,
  strict parser rejection (including malformed `CDS`/`CDNSKEY`), DNSKEY
  protocol/flags, RRSIG labels/signer, coverage separation, and a signed
  `CDS`/`CDNSKEY` round trip with corrupt-signature rejection (17 checks).
- `root-anchors.txt` — root trust anchor material used by `verify-chain.py`
  (algorithm 8 RSA/SHA-256 KSKs).

These are offline verification tools, not a resolver. They do not replace
patched Unbound for live validation.
