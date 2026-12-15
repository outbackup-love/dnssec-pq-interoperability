# Assay — offline DNSSEC verifier

The Assay is the offline verifier for this repository. The Mint produces
zones and fixtures; the Assay checks every signature and trust chain.

- `verify-mtl19.py` — verifies every RRSIG (including ZONEMD RRSIGs) in a
  signed zone for algorithms
  8 (RSA/SHA-256 via OpenSSL, RFC 3110 DNSKEY parsing), 13 (ECDSA P-256),
  18 (ML-DSA-44) and 19 (Python cSHAKE128 + Merkle path + ML-DSA-44), and
  checks DS digests. Usage:
  `python3 verify-mtl19.py <signed-zone> [expected-ds-sha256]`.
- `verify-zonemd.py` — independent RFC 8976 ZONEMD verifier for the SIMPLE
  scheme with SHA-384 (hash 1) and SHA-512 (hash 2); checks canonical wire
  ordering, apex ZONEMD and RRSIG exclusion, SOA serial, digest length,
  duplicate tuples and recomputed digests. Usage:
  `python3 verify-zonemd.py [--require-all] <signed-zone>`.
- `verify-chain.py` — starts from `root-anchors.txt` and verifies the chain
  from the root trust anchor through parent zones to a child zone. Root and
  parent verification supports RSA/SHA-256 (8) and ECDSA P-256 (13); child
  verification accepts 8/13/18/19 through `verify-mtl19.py`.
- `root-anchors.txt` — root trust anchor material used by `verify-chain.py`
  (algorithm 8 RSA/SHA-256 KSKs).

These are offline verification tools, not a resolver. They do not replace
patched Unbound for live validation.
