# Assay — offline DNSSEC verifier

The Assay is the offline verifier for this repository. The Mint produces
zones and fixtures; the Assay checks every signature and trust chain.

- `verify-mtl19.py` — verifies every RRSIG in a signed zone for algorithms
  13 (ECDSA P-256 via OpenSSL), 18 (ML-DSA-44 via OpenSSL) and 19
  (Python cSHAKE128 + Merkle path + OpenSSL ML-DSA-44), and checks DS
  digests. Usage: `python3 verify-mtl19.py <signed-zone> [expected-ds-19]`.
- `verify-chain.py` — starts from `root-anchors.txt` and verifies the chain
  from the root trust anchor through parent zones to a child zone.
- `root-anchors.txt` — root trust anchor material used by `verify-chain.py`.

These are offline verification tools, not a resolver. They do not replace
patched Unbound for live validation.
