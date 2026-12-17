# Algorithm 19 draft 07 ldns verification check — 2026-12-17

Patched ldns 1.8.3 (`mtl-mode-ldns` `29d32aa` with the updated
`patches/draft07/alg19-ldns-19.patch`) verified the draft 07 signing and
verification path on loopback files only.

- `draft07-vector`: `vector.test.alg19-draft07.signed` passed with `Zone is
  verified and complete`.
- `draft05-under-draft07`: `vector.test.alg19.signed` failed with bogus
  signatures under the draft 07 parser.
- `trailing`: one zero octet appended after a full signature failed.
- `flags`: condensed Flags changed to `0x0001` failed.
- `truncated`: final octet removed from a full signature failed.
- `dedup-zone`: Mint `--mtl-dedup` zone with the signed ladder on the first
  RRSIG and condensed later signatures passed.
- `dedup-response`: negative-response fixture with full NSEC and condensed SOA
  passed.

`tests/test-draft07-ldns.py` runs the seven checks and writes the query
outputs, negative and dedup zone inputs, build record and `checks.txt` here.
No live zone or server changed. `SHA256SUMS` covers the files.
