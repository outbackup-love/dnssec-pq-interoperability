# Algorithm 18/19 MTL measurements — 2026-12-20

Recorded local toolkit measurements for algorithms 18 and 19 draft 07 using
`tools/measure-mtl.py` with OpenSSL 3.5.3. A generated `bench.mtl.test.` zone
with 1, 16, 64 and 256 distinct A RRsets and dual SHA-384/SHA-512 ZONEMD was
signed with Mint (alg18, alg19 full, alg19 `--mtl-dedup`), verified with
Assay `complete` and checked with ZonedUp.

Files:
- `results.json`: machine-readable measurements, theoretical payload model
  and methodology notes.
- `results.md`: measurement tables and theoretical 64/4096-RRset payload
  model.

These are local toolkit measurements, not DNS traffic measurements and not a
BIND implementation benchmark. Signing and verification wall times include
Python/OpenSSL process startup; ML-DSA operation models count one sign/verify
per algorithm-18 RRSIG and one per unique algorithm-19 signed ladder.
