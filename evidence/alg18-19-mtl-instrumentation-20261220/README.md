# Instrumented algorithm 18/19 MTL toolkit — 2026-12-20

Instrumentation of a copied `alg19-public-clone` Release `0.3.25` toolkit
(HEAD `2a4c617bee81fc1454a0e6f009ffab2cf1a20e3c`) for counters and timers on
the algorithm 18/19 MTL paths. Python 3.13.18; OpenSSL 3.5.3 16 Sep 2025;
platform `Linux-7.3.6-2-default-x86_64-with-glibc2.44`.

## Instrumentation

- `instrumentation.patch` patches `Mint`, `Assay`, `ZonedUp` and
  `mldsa44.py`, and adds `mtl_counters.py`.
- `MTL_COUNTERS_OUT` names an output JSON path. When set, each process writes
  `{process, pid, counters, timers_seconds, meta}` once at exit via `atexit`.
  When unset, `ENABLED` is false, no counter JSON is written and the
  instrumented checks are skipped.
- Disabled mode is byte-identical to toolkit HEAD on the behaviour check
  (`bench.mtl.test.` count 16, algorithm 19 draft 07 dedup, dual ZONEMD, fixed
  seeds, `--deterministic`): `SIGNED_IDENTICAL`, `DS_IDENTICAL`,
  `ASSAY_STDOUT_IDENTICAL`, `ZONEDUP_STDOUT_IDENTICAL`, and no counter JSON
  written when the environment variable is unset (`behaviour-check.txt`).

### Counters

- Keccak/cSHAKE: `keccak_f_calls`, `cshake128_calls_total`,
  `cshake128_calls_hashlib_fast`, `cshake128_calls_keccak_pure`; timer
  `cshake128_seconds`.
- Mint signing: `ml_dsa_sign_calls_total`,
  `ml_dsa_sign_calls_alg18_rrsig`, `ml_dsa_sign_calls_alg18_main`,
  `ml_dsa_sign_calls_alg18_zonemd`,
  `ml_dsa_sign_calls_alg19_ladder_inner`,
  `ml_dsa_sign_calls_alg19_ladder_main`,
  `ml_dsa_sign_calls_alg19_ladder_zonemd`,
  `openssl_sign_subprocess_launches`.
- Assay parsing/verification: `assay_parse_zone_calls`,
  `signed_message_calls`, `mldsa_verify_calls`,
  `mldsa_pkey_convert_calls`, `mldsa_pkeyutl_verify_calls`,
  `mtl_preverify_calls`, `mtl_verify_calls`, `proof_root_calls`,
  `parse_signature_calls`, `parse_signature_error_calls`,
  `parse_signature_full_calls`, `parse_signature_condensed_calls`,
  `parse_signed_ladder_calls`, `rrsig_full_verifications`,
  `rrsig_condensed_verifications`, `ladder_cache_store_calls`,
  `ladder_cache_entries_retained`, `ladder_cache_lookups`,
  `ladder_cache_hits`, `ladder_cache_misses`,
  `ladder_cache_condensed_bucket_lookups`,
  `condensed_candidate_ladders_examined`.
- ZonedUp: `zonedup_parse_zone_calls`.
- Timers: `assay_parse_zone_seconds`, `signed_message_seconds`,
  `mldsa_verify_seconds`, `mldsa_pkey_convert_seconds`,
  `mldsa_pkeyutl_verify_seconds`, `mtl_verify_seconds`, `proof_root_seconds`,
  `parse_signed_ladder_seconds`, `zonedup_parse_zone_seconds`.

## 256-RRset results

Accounting medians (seconds):

| Variant | Verify wall | Zone parse | Canonicalise | Ladder parse | ML-DSA verify total | `proof_root` total | Additive sum | Other residual |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| alg18 | 6.3689 | 0.5598 | 0.0607 | 0.0000 | 5.5822 | 0.0000 | 6.2027 | 0.1662 |
| alg19-full | 11.4699 | 0.6535 | 0.0548 | 0.0241 | 0.0340 | 10.5537 | 11.3201 | 0.1498 |
| alg19-dedup | 10.7815 | 0.1372 | 0.0535 | 0.0002 | 0.0318 | 10.3821 | 10.6049 | 0.1766 |

Counters at 256 RRsets (520 RRSIGs per variant):

| Variant | Mint sign / OpenSSL launches | Assay verify calls | cSHAKE calls | Keccak-f | `proof_root` calls | Ladder hits/misses/retained | Condensed candidates | Parse full/cond |
|---|---:|---:|---:|---:|---:|---|---:|---|
| alg18 | 520 / 520 | 520 | 0 | 0 | 0 | 0/0/0 | 0 | 0/0 |
| alg19-full | 3 / 3 | 3 | 5138 | 10294 | 520 | 1037/3/3 | 0 | 1040/0 |
| alg19-dedup | 3 / 3 | 3 | 5138 | 10294 | 520 | 3/3/3 | 517 | 6/1034 |

## Invariants

All invariants across counts pass: `all_counters_identical_across_repeats`
true, `all_ok` true, `all_runs_ok` true, `mismatches` empty. The 256 checks
cover verify/sign operation models, RRSIG counts, expected cSHAKE totals
(5,138 calls / 10,294 Keccak-f), signature/ladder parse and cache accounting,
condensed candidates and RRSIG verification counts; see `summary.md` and
`results.json`.

## Scope

- Instrumented runs from the full sweeps (counts 1, 16, 64, 256, 512) are
  combined across five independent sweeps in
  `../alg18-19-mtl-sweeps-20261220/`. This directory records the
  instrumentation, method, summary and 256 extraction.
- All counters are inside the copied toolkit. Timers overlap; residual
  accounting includes process startup/import, `parse_signature`, cache
  checks, preverify wrapper, Assay coverage/output and other unmeasured code.
- `sample-256-record-run.jsonl` holds the 15 recorded 256-RRset runs (three
  variants, five repeats), extracted from the sweep raw records.

## Files

- `README.md`: this overview.
- `instrumentation.patch`: patch against toolkit 0.3.25 and `mtl_counters.py`.
- `summary.md`: full instrumented sweep summary.
- `results.json`: compact extraction of 256 accounting, derived statistics and
  invariants from the instrumented summary.
- `sample-256-record-run.jsonl`: 256-RRset sweep records with counters.
- `behaviour-check.txt`, `toolkit-HEAD-commit.txt`: disabled-mode check and
  base commit.
- `scripts/sweep_instrumented.py`, `scripts/build_summary.py`: sweep and
  summary scripts.
