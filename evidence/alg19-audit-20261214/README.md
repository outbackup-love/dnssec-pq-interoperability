# Algorithm-13/18/19 audit and chain evidence — 2026-12-14 (UTC)

Public evidence only; no private keys.

- `audit-cshake.txt` — direct C tests of `/opt/alg19/lib/libmtlslib.so`
  (`mtl_hash_cshake`) against NIST cSHAKE256 prefix and independent Python
  cSHAKE128 for `MTLLEAF`/`MTLINT`.
- `audit-verifier-negatives.txt` — verifier PASS for unmodified
  `quanta-classic`; FAIL for mutated A, inner signature byte, leaf randomizer,
  Merkle sibling, wrong DS digest, and `cccp`.
- `audit-alg13-negative.txt` — mutated alg-13 ECDSA RRSIG fails.
- `audit-verifier-all-rrsigs.txt` — R710 OpenSSL 3.5 verifier on all four
  zones; checks every alg-13, alg-18 and alg-19 RRSIG.
- `audit-kenzie-verifier.txt` — same on Kenzie OpenSSL 4.0.4.
- `audit-chain-r710.txt` — full chain from root anchor through `.love` and
  `sk8scott.love` to all four child zones (R710). `cccp` chain fails at child
  signature check as expected.
- `audit-chain-kenzie.txt` — chain verification on Kenzie OpenSSL 4.0.4.
- `audit-patch-review.txt` — patch SHA-256 values and proof that `&& 0` and
  `full_signature` no longer exist in the source.
- `verify-mtl19.py` — zone verifier for algorithms 13, 18 and 19.
- `verify-chain.py` and `root-anchors.txt` — root-anchored chain verifier.
- `MANIFEST.sha256`.

See `records/ALG19-AUDIT.md`.
