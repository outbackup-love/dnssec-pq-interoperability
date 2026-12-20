# Algorithm 18/19 Assay parsing profile and integrated performance work — 2026-12-21

Local profile and prototypes measured against toolkit 0.4.1, followed by the
changes integrated into toolkit 0.4.2. All output is local to the R710; no
resolver throughput or production claim is made.

## Profile findings (0.4.1, 512 RRsets)

- Baseline verification on the same zones with the C prefix-cached cSHAKE
  backend: 512 dedup wall 0.8497 s (zone parse 0.2720 s, 32% of wall;
  `signed_message` 0.1271 s, `proof_root` 0.1743 s, ML-DSA 0.0332 s); 512
  full wall 1.8888 s (zone parse 1.2558 s, 66%; `signed_message` 0.1282 s).
- Parse breakdown at 512 dedup: tokenization 137.6 ms (48%), RRSIG fields and
  timestamps 55.7 ms, owner canonicalization 50.9 ms, dispatch 18.0 ms,
  validation 6.7 ms, base64 4.1 ms. At 512 full tokenization was 1,094.8 ms
  (86% of parse) over about 4.0 MB of RRSIG base64 text.
- Other processing at 512 dedup: startup/import/compile about 0.125 s,
  denial about 0.043 s, main-loop residual about 0.045 s, preverify residual
  about 0.012 s.
- Repeated work: 2,068 `rdata_wire` calls for 1,032 `signed_message` calls
  (88.5 ms timer total); 512 full parsed 2,064 signed ladders for 3 distinct
  tails (43.1 ms).

## Changes integrated in 0.4.2

- Lazy canonical RDATA wire cache on each RR and one RDATA lookup per RR in
  `_signed_message_impl`, with the existing generic canonical wire path.
- Per-process caches for simple canonical names, wire names, type tokens,
  predicates, label counts and canonical owner keys, with fallback to
  Zone-Codecs for escapes, special characters and invalid names.
- Raw-tail SHA-256 lookup before signed-ladder decode in `mtl_preverify` and
  full-signature `mtl_verify`; new `ladder_decode_skipped_cached` counter.
- Zone-Codecs escape-free tokenizer regex fast path with exact fallback;
  Assay 14-digit timestamp constructor fast path with `strptime` fallback;
  cached type predicate lookups; single `strip`; list membership for `(`/`)`.
- Selectable hash backend: `Assay` and `Chain-ganger` accept
  `--hash-backend python|native|auto`. Python remains the default reference.
  `csrc/mtlcshake.c` builds `libmtlcshake.so`; `MTL_CSHAKE_LIB` selects an
  explicit path, otherwise it is loaded next to the toolkit. Native prefix
  caching saves one `keccak_f` permutation per MTL cSHAKE call. Native calls
  report `cshake128_calls_native`, prefix/generic split and
  `keccak_f_native_calls`; `cshake128_calls_total` and `keccak_f_calls` keep
  their meanings.

## Measured prototype progression

Five alternating repeats after one warm-up on the same signed zones with the
C prefix cSHAKE helper; medians in seconds. Raw summaries and records for
each stage are under `raw/`.

| Variant | 256 dedup wall / parse | 256 full wall / parse | 512 dedup wall / parse | 512 full wall / parse |
|---|---:|---:|---:|---:|
| 0.4.1 baseline | 0.4858 / 0.1378 | 1.0275 / 0.6335 | 0.8497 / 0.2720 | 1.8888 / 1.2558 |
| proto1 wire cache | 0.4710 / 0.1396 | 1.0113 / 0.6301 | 0.8092 / 0.2718 | 1.8405 / 1.2411 |
| proto2 name caches | 0.4323 / 0.1168 | 0.9485 / 0.6069 | 0.7363 / 0.2339 | 1.7961 / 1.2135 |
| proto3 ladder dedup | 0.4346 / 0.1158 | 0.9446 / 0.6100 | 0.7344 / 0.2326 | 1.7559 / 1.2130 |
| proto4 parser | 0.3402 / 0.0246 | 0.3836 / 0.0466 | 0.5521 / 0.0488 | 0.6287 / 0.0913 |
| 0.4.2 integrated native | 0.3385 / 0.0241 | 0.3797 / 0.0469 | 0.5391 / 0.0482 | 0.6208 / 0.0914 |

The integrated run used the 0.4.2 toolkit from the repository and
`libmtlcshake.so` built from `csrc/mtlcshake.c` with `--hash-backend native`.
All runs verified `ok: true` and preserved the expected proof roots, cSHAKE
calls and ladder cache counters. At 512 full, signed-ladder parses drop from
2,064 to 3 (`ladder_decode_skipped_cached` 2,061); at 512 dedup, cSHAKE calls
stay 11,282, `keccak_f` per-call sum 11,300 (plus 2 prefix setup), and
signed-message time is 0.0609 s (baseline 0.1271 s).

## Validation and limits

- Offline suites in 0.4.2 pass: generic canonical 127, assay 126, ML-DSA-44
  and MTL 85, MTL counters 25, new records 83, service-auth 28,
  operator-report 38, chain-ganger 9, DS digest 13, DHCID 12, OpenPGP 6 and
  vector 87.
- Tokenizer differential: 21,421 cases (real fixture/zone lines plus 4,000
  random quote/escape/comment/whitespace strings), 0 mismatches. Parse-error
  differential: 17 malformed-zone cases, 0 mismatches.
- Binary wire-format zone parsing was not prototyped because the toolkit
  emits and consumes presentation zones and has no binary zone format.
  Native Merkle-proof batching and parallel verification were not
  integrated; `proof_root` remains the next large component after parsing
  (about 0.166 s at 512 dedup, including about 0.133 s cSHAKE).
- Timings are local host observations with shared-host load variance; raw
  min/max/stdev and per-run records are included. The C helper is optional
  and native builds are platform-specific; Python remains the default path.

Files: `summary.md`/`summary.json` (prototype profile and recommendations),
`patches/` (incremental and combined prototype diffs), `scripts/` (benchmark,
profile, tokenizer and parse-error differentials), `raw/` (per-variant
summary and records), `logs/` (benchmark and differential logs). Absolute
host paths in copied text are normalized to `<home>`, `<repo>` and `<workdir>`.
