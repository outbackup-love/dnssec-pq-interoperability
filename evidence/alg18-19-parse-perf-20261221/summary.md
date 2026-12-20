# Assay verification and zone parsing profile, prototypes, and recommendations

Local measurement and prototype work only. No upstream toolkit file was edited. All output is under `<workdir>/parse-perf/`.

## Scope and method

- Snapshot: `<repo>` commit `5b77821` (v0.4.1) plus the uncommitted working-tree fixes present when copied at 2026-12-21 00:48 local. The source repository received further edits from another session after the copy; all experiment trees are frozen copies under this directory.
- cSHAKE backend: `mldsa44.py` and `libmtlcshake.so` copied from `cshake-proof-v2/toolkit`, run with `MTL_CSHAKE_C=prefix`.
- Assay arguments for every timed and profiled run: `--profile complete --require-algorithms 19 --at-time 20261220000000 --json --mtl-draft 07`.
- Timed runs: one warm-up per zone/mode, then five recorded repeats, alternating zone order. Medians reported unless stated. Every recorded run returned `ok: true` for all four zones and all variants.
- Zones:
  - 256: `<workdir>/zones/alg19-{dedup,full}-256.signed`
  - 512: `<workdir>/bind/zones-extra/alg19-{dedup,full}-512.signed`
- 512 structure: 2066 lines, 1032 RRSIG lines, 1034 data records. Full-zone RRSIG presentation lines are about 3.5–3.8 KB (base64 of 2648–2792 byte signatures); dedup-zone RRSIG lines are about 389–398 bytes except three full-ladder signatures.
- Prototype labels (not upstream code):
  - `proto1-wire-cache`: lazy canonical RDATA wire cache on each RR plus one-pass RDATA use in `_signed_message_impl`.
  - `proto2-name-cache`: proto1 plus caches for `canonical_name`, `wire_name`, `type_code`, `name_labels_count`, `canonical_owner_key`.
  - `proto3-ladder-dedup`: proto2 plus cache lookup by raw tail SHA-256 before parsing a signed ladder, in preverify and full-signature verify paths.
  - `proto4-parser`: proto3 plus fast tokenizer path with original fallback, fast canonical/wire name path with original fallback, fast 14-digit timestamp path with `strptime` fallback, cached type-name/type-predicate lookups, single `strip`, and list membership for `(`/`)`.

## Baseline timing (5 repeats, median seconds)

| Zone | Verify wall | Min / Max / Stdev | Zone parse | `signed_message` | Signed ladder parse | `proof_root` | cSHAKE128 | ML-DSA verify |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 256-dedup | 0.4858 | 0.4776 / 0.4915 / 0.0060 | 0.1378 | 0.0651 | 0.00018 | 0.0797 | 0.0643 | 0.0327 |
| 256-full | 1.0275 | 0.9968 / 1.0551 / 0.0246 | 0.6335 | 0.0646 | 0.02174 | 0.0797 | 0.0643 | 0.0335 |
| 512-dedup | 0.8497 | 0.8438 / 0.8984 / 0.0229 | 0.2720 | 0.1271 | 0.00018 | 0.1743 | 0.1412 | 0.0332 |
| 512-full | 1.8888 | 1.8740 / 1.9199 / 0.0192 | 1.2558 | 0.1282 | 0.04310 | 0.1740 | 0.1397 | 0.0339 |

Raw records: `raw/baseline-cprefix/`. Reviewer medians were 0.8164 s and 1.8304 s at 512; this host measured 0.8497 s and 1.8888 s on the same zones. Ratios of components are stable.

## Where the 277 ms parse time goes (512)

Timers added in `proto-timing/Assay`; one timer source overwrites another where noted. Medians of three runs; timer-instrumented parse totals are 282–303 ms (dedup) and 1256–1346 ms (full). `header_dispatch` is inclusive of `owner_canonical_name` due to nested timers; exclusive dispatch is the difference.

| Phase | 512-dedup ms | 512-full ms |
|---|---:|---:|
| `tokenize_zone_line` | 137.6 (48%) | 1094.8 (86%) |
| `owner_canonical_name` | 50.9 (18%) | 51.6 (4%) |
| `rrsig_fields_strptime` (ints, checks, 2 timestamps) | 55.7 (19%) | 58.0 (5%) |
| `header_dispatch` exclusive | 18.0 (6%) | 19.1 (1.5%) |
| `validation` (A/NSEC/DNSKEY/etc. syntax) | 6.7 (2%) | 6.6 (0.5%) |
| `rrsig_b64` | 4.1 (1.4%) | 11.8 (0.9%) |
| `dict_append` | 2.4 (0.8%) | 2.4 (0.2%) |
| `read_split` | 1.5 (0.5%) | 9.5 (0.7%) |
| Residual loop/exception overhead | ~10 | ~12 |

Raw: `raw/parse-timing/512-{dedup,full}.{1,2,3}.parse.json`. 256 baseline has the same proportions: dedup tokenize 69 ms of 144 ms; full tokenize 564 ms of 660 ms.

Notes:

- `tokenize_zone_line` is a Python character loop (`cur.append(c)`, repeated `len`) over the entire line. The full zone has about 4.0 MB of RRSIG base64 text over 1032 lines. cProfile counts 4.10 M list `append` and 4.30 M `len` calls on 512-full (589 k and 788 k on 512-dedup); cProfile itself inflates this loop by roughly 4x.
- The RRSIG field timer for 512-dedup is 55.7 ms. A direct microbenchmark of 2064 real timestamp strings gives `strptime` 45.75 ms median; the `datetime(...)` constructor path gives 8.32 ms median (`logs/timestamp-microbench.log`).
- `owner_canonical_name` runs 2066 times (once per record, including the repeated owner on RRSIG lines) and calls `split_labels` with a per-character Python loop. The zone has about 517 distinct owner strings.
- `header_dispatch` includes `type_name_from_token` and `is_zone_rr_type` (each calling `type_code_from_name`), the generator `any(tok in ('(', ')') for tok in p)` over 13-token RRSIG lines, TTL checks, and `is_absolute_name`.
- Validation includes 514 `ipaddress.IPv4Address` calls per 512 zone and 9000+ NSEC type-name conversions.

## Where the ~237 ms other processing goes (512-dedup)

Stage timers in `proto-timing/Assay` (`raw/stages-baseline/`), and `proto4-stage/` for the optimized tree (`raw/stages-proto4/`). Instrumented baseline wall for the stage run was 0.870–0.886 s. Components decompose as follows:

| Component | Baseline 512-dedup ms | Proto4 512-dedup ms |
|---|---:|---:|
| Process startup + compile + top-level imports (wall minus in-module) | ~94 | ~93 |
| Module load, argparse, setup before `parse_zone` | 32.9 | 32.1 |
| `parse_zone` | 287.5 | 46.9 |
| Group records into `by_type` / `rrsigs` | 1.15 | 0.96 |
| Draft-07 `mtl_preverify` loop | 45.3 | 45.1 |
| Main RRSIG loop (`signed_message` + `mtl_verify` + checks + printing) | 381.5 | 289.7 |
| Denial verification (`verify_denial`) | 42.5 | 41.3 |
| Post-denial output | 0.02 | 0.02 |

Main-loop components at baseline 512-dedup: `signed_message` 127–133 ms, `mtl_verify` 193–199 ms, loop residual 40–50 ms. `mtl_verify` contains `proof_root` 174–180 ms, which contains `cshake128_seconds` 141–145 ms; remaining `mtl_verify` time is signature parsing (~17 ms total across both preverify and verify passes) and Python wrapper/cache checks. `mtl_preverify` contains 3 ML-DSA OpenSSL verifications totaling 32–34 ms and signature parsing; on 512-full it also parses 1032 ladder tails totaling 43 ms across both passes.

For 512-full baseline, main loop is 405–436 ms, with `mtl_verify` 225–245 ms, `signed_message` 133–144 ms, and ladder parsing split across preverify and verify (44–51 ms total). Denial is 41–45 ms.

Accounting for review residual 237 ms at 512-dedup: startup/import/compile ~125 ms, preverify overhead outside ML-DSA ~12 ms, denial ~43 ms, main-loop per-RRSIG residual ~45 ms, grouping ~1 ms, plus timer/run variance.

## Repeated RDATA encode/decode and signature/ladder decoding

### RDATA wire encoding

Baseline `signed_message` calls `rdata_wire(rr)` twice per RR in single-RR RRsets: once as `sorted(..., key=rdata_wire)` and once inside the loop. For 512 profiles, cProfile counts 2068 `rdata_wire` calls for 1032 `signed_message` calls (1032 RRSIGs, one per RRset). Each presentation call re-encodes tokens: A calls `ipaddress.IPv4Address(...).packed` again after parse validation; NSEC calls `wire_name` and `type_bitmap` again after parse validation. Generic records also called `canonical_rdata_wire` again on already-canonical parse bytes.

Signed-message breakdown at baseline (`raw/stages-baseline/*.sm.counters.json`), timer-instrumented:

| Part | 512-dedup ms | 512-full ms |
|---|---:|---:|
| `rrsig_rdata_wo_sig` (mostly `wire_name(signer)`) | 23.5 | 21.0 |
| Sort incl. key `rdata_wire` calls | 50.9 | 44.8 |
| Loop total | 76.3 | 66.0 |
| Loop `rdata_wire` call | 42.6 | 37.0 |
| Loop owner `wire_name` + `struct.pack` + concat | 29.8 | 25.8 |
| Total `rdata_wire` timer (sort + loop) | 88.5 | 77.5 |

Measured effect of `proto1-wire-cache`: 512-dedup `signed_message` 0.1271 -> 0.0916 s, wall 0.8497 -> 0.8092 s; 512-full `signed_message` 0.1282 -> 0.0931 s, wall 1.8888 -> 1.8405 s. 256 zones show the same `signed_message` change (0.065 -> 0.047 s).

Measured effect of `proto2-name-cache`: 512-dedup parse 0.2718 -> 0.2339 s, `signed_message` 0.0916 -> 0.0657 s, wall 0.8092 -> 0.7363 s; 512-full parse 1.2411 -> 1.2135 s, `signed_message` 0.0931 -> 0.0658 s, wall 1.8405 -> 1.7961 s. Parse saves about 38 ms from owner canonical-name caching; verification saves about 26 ms from signer/owner wire-name and type-code caching.

### Identical signed ladders

Baseline 512-full counters: `parse_signature_calls` 2064 (preverify + verify for each of 1032 RRSIGs), `parse_signed_ladder_calls` 2064, `ladder_cache_lookups` 2064, hits 2061, misses 3. `parse_signed_ladder_seconds` median 0.04310 s (43.1 ms) for three distinct tails decoded 2064 times. 512-dedup has only 6 ladder parses (3 full signatures × 2 passes), 0.18 ms, so ladder dedup has no effect there.

Measured effect of `proto3-ladder-dedup`: 512-full `parse_signed_ladder_calls` 2064 -> 3, new counter `ladder_decode_skipped_cached` = 2061, `parse_signed_ladder_seconds` 0.04310 -> 0.00008 s, wall 1.7961 -> 1.7559 s (delta -0.0402 s). 512-dedup wall 0.7363 -> 0.7344 s (delta -0.0019 s, run noise). 256-full ladder parse 0.0217 -> 0.00008 s.

## Prototype results (5 repeats after warm-up, median seconds)

| Variant | Zone | Verify wall | Delta wall vs baseline | Parse wall | Delta parse | `signed_message` | `proof_root` | All ok |
|---|---|---:|---:|---:|---:|---:|---:|---|
| baseline | 256-dedup | 0.4858 | — | 0.1378 | — | 0.0651 | 0.0797 | true |
| proto4 | 256-dedup | 0.3402 | -0.1456 | 0.0246 | -0.1132 | 0.0310 | 0.0794 | true |
| baseline | 256-full | 1.0275 | — | 0.6335 | — | 0.0646 | 0.0797 | true |
| proto4 | 256-full | 0.3836 | -0.6439 | 0.0466 | -0.5869 | 0.0315 | 0.0802 | true |
| baseline | 512-dedup | 0.8497 | — | 0.2720 | — | 0.1271 | 0.1743 | true |
| proto1 | 512-dedup | 0.8092 | -0.0405 | 0.2718 | -0.0002 | 0.0916 | 0.1707 | true |
| proto2 | 512-dedup | 0.7363 | -0.1134 | 0.2339 | -0.0381 | 0.0657 | 0.1719 | true |
| proto3 | 512-dedup | 0.7344 | -0.1153 | 0.2326 | -0.0394 | 0.0651 | 0.1704 | true |
| proto4 | 512-dedup | 0.5521 | -0.2976 | 0.0488 | -0.2232 | 0.0615 | 0.1720 | true |
| baseline | 512-full | 1.8888 | — | 1.2558 | — | 0.1282 | 0.1740 | true |
| proto1 | 512-full | 1.8405 | -0.0483 | 1.2411 | -0.0147 | 0.0931 | 0.1730 | true |
| proto2 | 512-full | 1.7961 | -0.0927 | 1.2135 | -0.0423 | 0.0658 | 0.1738 | true |
| proto3 | 512-full | 1.7559 | -0.1329 | 1.2130 | -0.0428 | 0.0661 | 0.1771 | true |
| proto4 | 512-full | 0.6287 | -1.2601 | 0.0913 | -1.1645 | 0.0619 | 0.1733 | true |

Ratios proto4/baseline: 256-dedup wall 0.700, parse 0.179; 256-full wall 0.373, parse 0.074; 512-dedup wall 0.650, parse 0.179; 512-full wall 0.333, parse 0.073.

Full per-variant tables including 256 variants, min/max/stdev, `mtl_verify`, `cshake128`, ladder parse, counter medians: `raw/{baseline-cprefix,proto1-wire-cache,proto2-name-cache,proto3-ladder-dedup,proto4-parser}/summary.json` and `summary.json` here.

### Proto4 parse breakdown (instrumented copy, 3 runs)

| Phase | 512-dedup ms | 512-full ms |
|---|---:|---:|
| `tokenize` | 12.5 | 37.3 |
| `header_dispatch` exclusive | 8.2 | 8.5 |
| `rrsig_fields_strptime` | 12.5 | 12.8 |
| `rrsig_b64` | 2.9 | 13.0 |
| `validation` | 5.9 | 5.8 |
| `owner_canonical_name` | 4.4 | 4.4 |
| `dict_append` | 2.1 | 2.1 |
| `read_split` | 1.5 | 9.4 |
| Total (instrumented) | 56.9 | 100.6 |

Proto4 remaining wall at 512-dedup (stage run): startup/compile/import ~0.093 s, setup 0.032 s, parse 0.047 s, preverify 0.045 s (ML-DSA 0.034 s), main loop 0.290 s (`signed_message` 0.062 s, `mtl_verify` 0.193 s with `proof_root` 0.174 s and cSHAKE 0.139 s), denial 0.041 s. At 512-full: startup/compile/import ~0.093 s, setup 0.031 s, parse 0.091 s, preverify 0.061 s, main loop 0.304 s (`signed_message` 0.062 s, `mtl_verify` 0.207 s, `proof_root` 0.173 s, cSHAKE 0.138 s), denial 0.041 s.

Binary wire-format zone reader: not prototyped; the toolkit emits and consumes presentation zones, and no binary zone format exists in the repository to measure. Text parser prototype measured above.

## Verification and tests for prototype

- `tests/test-assay.py --work-dir work/test-assay`: PASS 126 checks (`logs/test-assay-proto4.log`).
- `tests/test-mldsa44.py`: PASS 79 checks (`logs/test-mldsa44-proto4.log`).
- `tests/test-mtl-counters.py`: PASS 23 checks (`logs/test-mtl-counters-proto4.log`).
- `tests/test-generic-canonical.py`: PASS 125 checks (`logs/test-generic-canonical-proto4.log`).
- `tests/test-new-records.py`: PASS 83 checks (`logs/test-new-records-proto4.log`).
- Tokenizer differential (baseline vs proto4 `tokenize_zone_line`, real fixture/zone lines plus 4000 random quote/escape/comment/whitespace cases): 21421 cases, 0 mismatches (`scripts/test_tokenizer_equiv.py`, `logs/tokenizer-equiv.log`).
- Parse-error differential (17 malformed-zone cases including bad dates, escapes, non-ASCII, empty/long labels, quotes, comments, parentheses): 0 mismatches in return code and stdout (`scripts/test_parse_errors.py`, `logs/parse-errors-equiv.log`).

Test harness `test-repo/` uses copies of proto4 `Assay`, `Zone-Codecs`, `mldsa44.py` and symlinks to the snapshot's tests/fixtures/tools; no file in the source snapshot was edited.

## Artifacts

- `baseline/`: frozen v0.4.1 snapshot with C-prefix cSHAKE mldsa44.
- `proto1-wire-cache/`, `proto2-name-cache/`, `proto3-ladder-dedup/`, `proto4-parser/`: frozen prototype trees.
- `patches/01-wire-cache.diff`, `02-name-cache.diff`, `03-ladder-dedup.diff`, `04-fast-parser.diff`, `combined-proto4.diff`: unified diffs against `baseline/` (Assay, Zone-Codecs, mldsa44.py).
- `scripts/bench.py`: timing harness; `scripts/profile_verify.py`: cProfile runner; `scripts/test_tokenizer_equiv.py`, `scripts/test_parse_errors.py`: equivalence checks; `scripts/...` stage/parse instrumentation live in `proto-timing/`, `proto4-timing/`, `proto4-stage/`.
- `raw/cprofile-baseline/`: cProfile stats and text reports for 512-dedup and 512-full; `raw/parse-timing/`, `raw/stages-baseline/`, `raw/stages-proto4/`.
- `logs/`: bench logs, test logs, tokenizer/error differential logs, timestamp microbench.
- `summary.json`: structured medians, stage and parse breakdowns, test status.

## Recommendations and risk

1. Land `proto1-wire-cache` style change in `Assay`: lazy canonical wire cache on each RR and one RDATA lookup per RR in `_signed_message_impl`. Risk low. Keep the existing `rr['wire']` generic path and add a distinct cache key. Consider moving A/AAAA/NSEC wire production into parse validation so the validation call and wire encoding share one decode; measure before changing error ordering.
2. Land name caches and the fast simple-name path from `proto2`/`proto4`, with fallback to `_rdata` for any name containing escapes, non-safe characters, or validation errors. Risk low to medium: the fast path must retain `split_labels` label-length, total-length, ASCII, and escaping rules; add differential fuzz cases for uppercase, escapes, special presentation characters, root, and empty labels. Caches are per-process dictionaries; bound or clear them per verification if long-lived use is expected.
3. Land `proto3-ladder-dedup`: hash raw tail bytes and check the `(sid, pubkey)` ladder bucket before `_parse_signed_ladder` in both `mtl_preverify` and full-signature `mtl_verify`. Risk low; cache-hit semantics rely on the existing SHA-256 tail-hash key. Keep structural validation on misses. Counter expectations change (`parse_signed_ladder_calls` 2064 -> 3 on 512-full, new `ladder_decode_skipped_cached`); update tests/docs accordingly. Remaining duplicate `_parse_signature` pass between preverify and verify costs about 16.5 ms of `parse_signature_seconds`; caching parsed signatures per RRSIG is a further small option with medium risk around error order and counters.
4. Land parser changes in stages: `Zone-Codecs.tokenize_zone_line` regex fast path with exact fallback; `Assay` timestamp constructor fast path with `strptime` fallback on any exception; cached type-name/type-predicate lookups; `'(' in p or ')' in p`; single `strip`; fast canonical/wire names with fallback. Risk low with the differential logs above; `Zone-Codecs` tokenizer is shared by Assay/Mint/ZonedUp, so run all record and signing suites. Note `tokenize_zone_line` fast path condition excludes `"`, `\\`, and `;`; keep that fallback condition tested.
5. Native Merkle proof processing is the next measured target after parsing: proto4 512-dedup wall 0.552 s still spends `proof_root` 0.173 s (cSHAKE 0.139 s) and `mtl_verify` wrapper overhead outside `proof_root`; 11,282 cSHAKE calls cross Python ctypes per 512 zone. Prototype a C helper that walks the whole path or batches leaf/proof calls, returning the same proof root and counters, with differential tests against the Python/C-prefix paths. Risk medium to high: keep thread-safety guarantees and exact framing/draft behavior.
6. Parallel verification: after proto4, independent per-RRSIG work is dominated by `proof_root`/cSHAKE 0.173 s, denial 0.041 s, and startup/import 0.125 s; parsing is 0.047–0.091 s and ML-DSA is 0.034 s. A thread pool over RRSIG verification could overlap C ctypes cSHAKE calls; prewarm/lock the ladder cache, make counters/timers thread-safe, and preserve deterministic output ordering. No parallel prototype was timed in this task; treat as untested next work.
7. Denial verification is 0.041–0.043 s at 512 and was unchanged by proto4 (~0.041 s). Profile `verify_denial` separately before investing; candidate wins are set construction and repeated `canonical_owner_key`/`wire_name` calls already partly cached.
8. Host caveats: runs shared the R710 with other sessions and earlier work noted host load; raw repeats and min/max/stdev are in `summary.json`. cProfile and parse/stage instrumentation timers add overhead; use the uninstrumented `bench.py` medians for prototype results and instrumented runs for phase attribution.
