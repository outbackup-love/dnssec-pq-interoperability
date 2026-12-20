# 0.4.2 name preservation, ZonedUp codec and performance work — 2026-12-21

Fixes for external review findings reproduced against toolkit 0.4.1, plus
performance changes from the parsing profile.

## Lossless embedded names (defect 5.1)

- Zone-Codecs adds `abs_name_preserve` and `wire_name_preserve` so newer
  name-bearing types keep original label octets. Native encoders for SVCB,
  HTTPS, IPSECKEY gateway names, HIP rendezvous servers, DSYNC targets,
  AMTRELAY relay names, DELEG/DELEGPARAM names and NSEC next names use the
  preserve path. Canonical lowercase folding remains limited to NS, CNAME,
  PTR, DNAME, SOA, MX, RP, NAPTR, SRV and RRSIG (RFC 4034 section 6.2 / RFC
  6840 section 5.1).
- Mint resolves the same embedded names with `abs_name_preserve` and keeps
  original `$ORIGIN` text for relative names. The dead generic branch in
  Zone-Codecs `_rdata_wire_native` was removed.
- `tests/test-generic-canonical.py` adds mixed-case native/generic
  equivalence for every name-bearing type, including SVCB, HTTPS, IPSECKEY,
  HIP, DSYNC, AMTRELAY, DELEG, DELEGPARAM and NSEC, relative SVCB target
  resolution, an end-to-end generic-then-native SVCB signed-zone check and
  an escaped-name ZONEMD zone.

## ZonedUp shared codec (defect 5.2)

- ZonedUp drops its private `wire_name`, `canonical_owner_key` and
  `abs_name` helpers and uses Zone-Codecs directly. It tokenizes with the
  shared `tokenize_zone_line` and tests zone membership on canonical reversed
  label tuples (`is_in_zone`), so escaped owner `a\046b` (wire label `a.b`)
  hashes and filters correctly. Mint, Assay and ZonedUp agree on the
  escaped-name ZONEMD digest.
- Operator-Report and Chain-ganger use the shared Zone-Codecs name encoder.

## Review minor items

- Unknown TLSA/SMIMEA usage, selector or matching-type assignments raise
  `UnsupportedRdataError`, a distinct subclass of `RdataError`, while
  structural length/format errors remain `RdataError`. The regression suite
  checks both classes.
- MTL aggregate counter reset and final collection occur outside the measured
  concurrent workload; per-call counts stay exact across threads. This is
  documented in `docs/MTL-MEASUREMENTS.md`.
- Assay parser and repeated-work changes from the parsing profile are in
  `evidence/alg18-19-parse-perf-20261221/` and summarized below.

## Performance integrated in 0.4.2

- Assay caches canonical RDATA wire bytes per RR and uses one RDATA lookup
  per RR in canonical sorting; caches simple name, owner-key, label-count and
  type-predicate lookups with fallback to Zone-Codecs; uses a regex fast path
  for escape-free tokenization; uses a 14-digit timestamp constructor fast
  path with `strptime` fallback; and skips signed-ladder decode when an exact
  authenticated tail SHA-256 is already in the `(SID, pubkey)` bucket, adding
  the `ladder_decode_skipped_cached` counter.
- `mldsa44.py` gains `--hash-backend python|native|auto` in Assay and
  Chain-ganger. `csrc/mtlcshake.c` is the reviewed thread-safe prefix-cached
  C cSHAKE128 helper; `libmtlcshake.so` is loaded from `MTL_CSHAKE_LIB` or
  next to the toolkit. Python remains the default; `native` raises when the
  library is missing; `auto` falls back to Python. Native calls report
  `cshake128_calls_native`, split prefix/generic, and
  `keccak_f_native_calls` while preserving `cshake128_calls_total` and
  `keccak_f_calls`.
- Median local Assay verify wall times on the same 256/512 zones (warm-up 1,
  5 repeats, native backend in both baseline and 0.4.2): 512 dedup 0.8497 s
  to 0.5391 s and 512 full 1.8888 s to 0.6208 s; zone parse at 512 full
  1.2558 s to 0.0914 s. Details and prototypes: `evidence/alg18-19-parse-perf-20261221/`.

## Validation

`test-output.txt` records the offline checks run on 2026-12-21. All suites
pass: generic canonical 127, assay 126, ML-DSA-44/MTL 85 (including native C
build, primitive differential, auto fallback and CLI parity), MTL counters 25
(including native counters), new records 83, service-auth 28, operator-report
38, chain-ganger 9, DS digest 13, DHCID 12, RFC 9980 OpenPGP 6 and default
algorithm-19 vectors 87. Escape-free tokenizer differential: 21,421 cases, 0
mismatches; malformed-zone parse-error differential: 17 cases, 0 mismatches.

No live zone, server or NS-Global record changed in 0.4.2.
