# Algorithm 19 validator audit — 2026-12-21

Audit of the MTL library and the draft 05 and draft 07 patched Unbound
validators against toolkit 0.4.2 verification and cache rules. No live zone,
server, package or service changed.

## Changes verified

- MTL parser: authentication-path flags, sibling-count bound (64), leaf and
  rung range bounds, rung width and containment, ladder flags, nonempty ladder,
  ascending non-overlapping rungs, helper bounds and exact inner-signature and
  signed-ladder tail lengths. `mtl_rung` selects an exact index pair and
  `mtl_verify` computes proof steps from `rung_left`, including 64-sibling
  proofs. The corrupt signed-ladder test mutates the signed-ladder buffer.
- Unbound ladder cache (draft 05 and draft 07): key includes SID, canonical
  lowercase signer name, SHA-256 of DNSKEY public bytes and SHA-256 of the
  complete signed ladder. Multiple authenticated tails for one SID/signer/key
  are retained. `ladder_cache_find_ladder` returns a caller-owned copy.
  `ladder_cache_verify_condensed` tries every matching candidate and reports
  no-candidate, verified, and candidate-proof-failed separately.
- Unbound validator (draft 05 and draft 07): strict signature framing and
  structure checks, algorithm-19 inner signature length 2420, key-bound
  condensed verification, cached candidate proof failure returns bogus for a
  condensed signature, malformed RRSIG and signer-name bounds, response
  buffer/free fixes in `process_updated_ladder`, and a restart bound on full
  ladder extension requests. Draft 05 accepts full `0x01` signatures only.
- Tests: draft 05 and draft 07 Unbound unit vectors regenerated with cSHAKE;
  cache tests cover duplicate SID retention, tail reuse, signer binding and
  public-key binding; parser tests cover nonzero flags, sibling count 65, rung-range mismatch and truncation. Server check adds malformed ladder
  rungs, sibling count 65 and a tampered condensed signature against a
  cached ladder.

## Results

- MTL `make -C test check`: `mtltest` PASS (`mtl-test.log`).
- Draft 07 Unbound `unittest`: 1,305,674 checks ok (`draft07-unbound-unittest.log`).
- Draft 05 Unbound `unittest`: 1,305,620 checks ok (`draft05-unbound-unittest.log`).
- Draft 07 server check with stock NSD 4.10.1 and draft 07 patched Unbound:
  9 checks PASS (`server/checks.txt`). Valid draft 07 and deduplicated negative
  responses return AD; draft 05, trailing octet, nonzero condensed flags,
  truncated signature, overlapping ladder rungs, sibling count 65 and
  tampered condensed signature over a cached ladder return SERVFAIL.
- Draft 05 operational suite with stock NSD 4.10.1 and draft 05 patched
  Unbound: 88 checks PASS (`draft05-operational-report.txt`), with algorithm
  19 full `0x01` signatures validating across the operational record set and
  the corrupted LOC RRSIG returning SERVFAIL.
- Patch apply-check on base commits: MTL, draft 05 Unbound plus OpenSSL 4
  patch, and draft 07 Unbound patches apply (`patch-apply-check.txt`).

## Files

- `mtl-test.log`, `draft05-unbound-build.log`, `draft07-unbound-build.log`
- `draft05-unbound-unittest.log`, `draft07-unbound-unittest.log`
- `draft05-operational-report.txt`, `patch-apply-check.txt`
- `server/`: queries, logs, zone files, build metadata and rollback records
  from `tests/test-draft07-server.py`.
