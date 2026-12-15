# Algorithm-13/18/19 audit and chain evidence — 2026-12-14

Public audit snapshot; no private keys. Summary: `docs/ALG19-AUDIT.md`.

- `audit-cshake.txt` — C `mtl_hash_cshake` tests against NIST and Python
  cSHAKE128/256.
- `audit-verifier-negatives.txt`, `audit-alg13-negative.txt` — Assay PASS
  for valid zones and FAIL for mutated signatures, paths, DS digest and
  corrupted zones.
- `audit-verifier-all-rrsigs.txt`, `audit-kenzie-verifier.txt` —
  every-RRSIG verification on R710 (OpenSSL 3.5) and Kenzie (4.0.4).
- `audit-chain-r710.txt`, `audit-chain-kenzie.txt` — root-anchored chain
  verification through `.love` and `sk8scott.love` to child zones.
- `audit-patch-review.txt` — patch hashes and cleanup proof.
- `verify-mtl19.py`, `verify-chain.py`, `root-anchors.txt` — verification
  tool copies at capture time.
- `MANIFEST.sha256` — SHA-256 of all files except the manifest.
