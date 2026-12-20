# Algorithm 19 MTL and Unbound base upgrade — 2026-12-21

Audit and rebase of the algorithm-19 MTL, draft 05 Unbound and draft 07
Unbound validator patches onto the current Verisign fork and MTL releases.
No live zone, server, package or service changed.

## Base commits

- MTL `50ad053` (`MTLLIB_1_3_3`).
- Verisign `mtl-mode-unbound` `origin/main` `c2ba247`
  (`EOY-2026-DRAFT-UPDATES`, based on Unbound 1.26.3).
- NLnetLabs Unbound `master` `590098ff` is 1.26.4-dev and four commits ahead
  of fork main. The patches target fork main; the delta is recorded here.

## Changes verified

- MTL 1.3.3: strict parser bounds for authentication-path and ladder flags,
  the 64-sibling bound, rung width, containment and ordering, and exact inner
  signature and signed-ladder tail lengths; `mtl_rung` index-pair selection
  and proof steps relative to `rung_left`. In-tree cSHAKE128 and cSHAKE256
  remove the OpenSSL 4 `CSHAKE-*` EVP digest dependency; the provider
  configure option is enabled only when OpenSSL is 4.1 or later. Four lazy
  atomic cSHAKE prefix states are shared across threads. Counters
  `mtl_cshake_count`, `mtl_keccak_f_count` and `mtl_prefix_setup_keccak_f`
  are added, and `-DMTL_DISABLE_COUNTERS` compiles them out.
- Draft 07 Unbound on Unbound 1.26.3: ladder cache entries and lookup bind
  SID, canonical lowercase signer, SHA-256 DNSKEY public bytes and SHA-256
  full signed ladder, retaining every authenticated tail; a caller-owned copy
  is returned. Condensed verification tries all matching cached ladders.
  A query-local ladder list is pre-authenticated from full signatures before
  RRset validation so condensed signatures verify in any order and across
  global cache eviction. Downstream encoding appends the authenticated cached
  ladder to each RRSIG for normal clients and falls back to the original full
  RRSIG bytes when no ladder is available. Internal SigTags are not
  synthesized. Destructive `rrsig_apply_cache_strategy` cache compaction is
  removed; full RRSIG bytes are cached and ladders are authenticated during
  validation. Message pre-scan uses a SID filter, validation attempt budget
  and carrier cap 16. Counters `mtl.*` are exposed through `mesh`,
  `unbound.h`, `stats.c`, `remote.c` and `unbound-control`. Unit tests cover
  key and tail binding, duplicate ladders, wildcard ambiguity, external
  buffers, rung coverage, local ladders after cache clear, concurrent cache
  operations and parser rejection.
- Draft 05 Unbound on Unbound 1.26.3: carries draft 05 full `0x01` framing on
  the same hardening and cache implementation; full signatures only.

## Results

- MTL `make -C test check`: `mtltest` PASS, 95 checks
  (`mtl/mtltest.log`). `-DMTL_DISABLE_COUNTERS` build and `mtltest` PASS
  (`mtl/mtl133-nocount-*.log`, `mtl/mtltest-nocount.log`). Eight-thread cSHAKE
  check reports `bad=0 cskahe_calls=3200 keccak_f=3202 setup=2`
  (`mtl/mtl133-thread-check.log`). Clean apply-check build and `mtltest` PASS
  (`mtl/check-mtl133-test.log`).
- Draft 07 Unbound on `c2ba247`: build PASS, `unittest` 1,306,847 checks ok,
  upstream `make test` PASS (`unbound-draft07/`).
- Draft 05 Unbound on `c2ba247`: build PASS, `unittest` 1,306,492 checks ok,
  upstream `make test` PASS, stock NSD operational suite PASS 88 checks
  (`unbound-draft05/`).
- Draft 07 server check with stock NSD 4.10.1 and draft 07 patched Unbound
  1.26.3: 12 checks PASS (`server/checks.txt`). Valid draft 07, dedup, reuse
  after ladder-cache flush, evicted-full, and condensed-before-carrier
  `deduprev` responses return AD; draft 05, trailing octet, nonzero condensed
  flags, truncated signature, overlapping ladder rungs, sibling count 65 and
  tampered condensed signature over a cached ladder return SERVFAIL.
- Repeated-query ladder reuse: after warm-up and `flush_ladder`, 10 queries
  record `mtl.ladder.full=10`, `mtl.ladder.cached=9`, `mtl.ladder.inner=1`,
  `mtl.proof.verify=10`, `mtl.condensed.candidates=10` and 10 AD responses
  (`server/reuse-delta.txt`). `deduprev` delta records
  `mtl.preverify.scan=1`, `mtl.preverify.carriers=1`, one condensed
  verification, one cached ladder and one inner full verification
  (`server/deduprev-delta.txt`).
- Patch apply-check on base commits: MTL on `50ad053`, draft 05 Unbound on
  `c2ba247`, draft 05 OpenSSL 4 patch on `c2ba247` together, and draft 07
  Unbound on `c2ba247` (`patch-apply-check.txt`).

## Files

- `patch-apply-check.txt`
- `mtl/`: configure, build, test, no-counter and thread-check logs for MTL
  1.3.3, clean apply-check logs and `cshake_thread_check.c`.
- `unbound-draft07/`: configure, autoreconf, build, unit-test and upstream
  `make test` logs.
- `unbound-draft05/`: configure, build, unit-test, upstream `make test` and
  88-check operational report.
- `server/`: queries, logs, zone files, stats deltas, 12-check output, build
  metadata and rollback records from `tests/test-draft07-server.py`.
