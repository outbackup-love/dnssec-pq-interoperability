# Instrumented algorithm 18/19 MTL sweep

Toolkit: alg19-public-clone HEAD commit 2a4c617 (Release 0.3.25), instrumented copies only; generated 2026-12-20T11:20:22Z; Python 3.13.18; OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025).

Counts: 1, 16, 64, 256, 512; variants: alg18, alg19-full, alg19-dedup. Each count/variant ran one unrecorded warm-up then 5 recorded repeats (3 for 512). Variant order was shuffled per repeat with seeded random.Random; order seeds and orders are in `raw/order.json` and every raw record. Master seed 2026122005. at-time 20261220000000, draft 07 for algorithm 19, profile complete, dual ZONEMD SHA-384+SHA-512.

## Medians per count/variant

| Count | Variant | Runs | Sign s | Verify s | ZONEMD s | Peak RSS KiB | Zone bytes | RRSIG payload bytes | RRSIGs | Full/Cond | Unique ladders | Sign ops | Verify ops | Verify ok | ZONEMD ok |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|
| 1 | alg18 | 5 | 0.1945 | 0.2340 | 0.1142 | 26508 | 37634 | 24200 | 10 | 10/0 | 0 | 10 | 10 | True | True |
| 1 | alg19-full | 5 | 0.1952 | 0.2484 | 0.1174 | 26716 | 40106 | 26064 | 10 | 10/0 | 3 | 3 | 3 | True | True |
| 1 | alg19-dedup | 5 | 0.1974 | 0.2429 | 0.0862 | 26488 | 16866 | 8620 | 10 | 3/7 | 3 | 3 | 3 | True | True |
| 16 | alg18 | 5 | 0.4102 | 0.5917 | 0.2453 | 26684 | 139221 | 96800 | 40 | 40/0 | 0 | 40 | 40 | True | True |
| 16 | alg19-full | 5 | 0.3276 | 0.6554 | 0.2708 | 26716 | 153933 | 107872 | 40 | 40/0 | 3 | 3 | 3 | True | True |
| 16 | alg19-dedup | 5 | 0.3192 | 0.6066 | 0.1086 | 26524 | 27837 | 13300 | 40 | 3/37 | 3 | 3 | 3 | True | True |
| 64 | alg18 | 5 | 1.1132 | 1.7075 | 0.6783 | 27348 | 464325 | 329120 | 136 | 136/0 | 0 | 136 | 136 | True | True |
| 64 | alg19-full | 5 | 0.7552 | 2.4785 | 0.7548 | 27488 | 521917 | 372320 | 136 | 136/0 | 3 | 3 | 3 | True | True |
| 64 | alg19-dedup | 5 | 0.7437 | 2.2848 | 0.1709 | 26700 | 68653 | 32372 | 136 | 3/133 | 3 | 3 | 3 | True | True |
| 256 | alg18 | 5 | 3.9488 | 6.2712 | 2.3687 | 30296 | 1764894 | 1258400 | 520 | 520/0 | 0 | 520 | 520 | True | True |
| 256 | alg19-full | 5 | 2.4389 | 11.3182 | 2.6994 | 30720 | 2010902 | 1442400 | 520 | 520/0 | 3 | 3 | 3 | True | True |
| 256 | alg19-dedup | 5 | 2.4359 | 10.6502 | 0.4600 | 27680 | 248966 | 120948 | 520 | 3/517 | 3 | 3 | 3 | True | True |
| 512 | alg18 | 3 | 7.8607 | 12.3624 | 4.7388 | 33964 | 3498926 | 2497440 | 1032 | 1032/0 | 0 | 1032 | 1032 | True | True |
| 512 | alg19-full | 3 | 4.9342 | 24.3688 | 5.3567 | 34884 | 4009126 | 2880096 | 1032 | 1032/0 | 3 | 3 | 3 | True | True |
| 512 | alg19-dedup | 3 | 4.9726 | 23.1293 | 0.8588 | 28880 | 502294 | 249972 | 1032 | 3/1029 | 3 | 3 | 3 | True | True |

## Invariants at 256 and 512

All invariants across all counts: **PASS** (mismatches: 0; counters identical across repeats: True; all runs ok: True).

| Count | Variant | Check | Expected | Actual | OK |
|---:|---|---|---:|---:|---|
| 256 | alg18 | mldsa_verify_calls_eq_op_model | 520 | 520 | True |
| 256 | alg18 | mldsa_sign_calls_total_eq_op_model | 520 | 520 | True |
| 256 | alg19-full | mldsa_verify_calls_eq_op_model | 3 | 3 | True |
| 256 | alg19-full | mldsa_sign_calls_total_eq_op_model | 3 | 3 | True |
| 256 | alg19-full | proof_root_calls_eq_rrsig_count | 520 | 520 | True |
| 256 | alg19-full | mtl_preverify_calls_eq_rrsig_count | 520 | 520 | True |
| 256 | alg19-full | mtl_verify_calls_eq_rrsig_count | 520 | 520 | True |
| 256 | alg19-full | cshake128_calls_256_expected_5138 | 5138 | 5138 | True |
| 256 | alg19-full | parse_signature_calls_eq_preverify_plus_verify | 1040 | 1040 | True |
| 256 | alg19-full | parse_signed_ladder_calls_eq_2x_rrsig | 1040 | 1040 | True |
| 256 | alg19-full | ladder_cache_lookups_eq_2x_rrsig | 1040 | 1040 | True |
| 256 | alg19-full | ladder_cache_hits_eq_lookups_minus_misses | 1037 | 1037 | True |
| 256 | alg19-full | ladder_cache_misses_eq_unique_ladders | 3 | 3 | True |
| 256 | alg19-full | ladder_cache_entries_retained_eq_unique_ladders | 3 | 3 | True |
| 256 | alg19-full | condensed_candidate_ladders_examined_eq_0 | 0 | 0 | True |
| 256 | alg19-full | rrsig_full_verifications_eq_rrsig_count | 520 | 520 | True |
| 256 | alg19-dedup | mldsa_verify_calls_eq_op_model | 3 | 3 | True |
| 256 | alg19-dedup | mldsa_sign_calls_total_eq_op_model | 3 | 3 | True |
| 256 | alg19-dedup | proof_root_calls_eq_rrsig_count | 520 | 520 | True |
| 256 | alg19-dedup | mtl_preverify_calls_eq_rrsig_count | 520 | 520 | True |
| 256 | alg19-dedup | mtl_verify_calls_eq_rrsig_count | 520 | 520 | True |
| 256 | alg19-dedup | cshake128_calls_256_expected_5138 | 5138 | 5138 | True |
| 256 | alg19-dedup | parse_signature_calls_eq_preverify_plus_verify | 1040 | 1040 | True |
| 256 | alg19-dedup | ladder_cache_misses_eq_unique_ladders | 3 | 3 | True |
| 256 | alg19-dedup | ladder_cache_entries_retained_eq_unique_ladders | 3 | 3 | True |
| 256 | alg19-dedup | condensed_candidate_ladders_examined_eq_condensed | 517 | 517 | True |
| 256 | alg19-dedup | parse_signed_ladder_calls_eq_2x_full | 6 | 6 | True |
| 256 | alg19-dedup | ladder_cache_lookups_eq_2x_full | 6 | 6 | True |
| 256 | alg19-dedup | rrsig_condensed_verifications_eq_condensed_rrsig_count | 517 | 517 | True |
| 512 | alg18 | mldsa_verify_calls_eq_op_model | 1032 | 1032 | True |
| 512 | alg18 | mldsa_sign_calls_total_eq_op_model | 1032 | 1032 | True |
| 512 | alg19-full | mldsa_verify_calls_eq_op_model | 3 | 3 | True |
| 512 | alg19-full | mldsa_sign_calls_total_eq_op_model | 3 | 3 | True |
| 512 | alg19-full | proof_root_calls_eq_rrsig_count | 1032 | 1032 | True |
| 512 | alg19-full | mtl_preverify_calls_eq_rrsig_count | 1032 | 1032 | True |
| 512 | alg19-full | mtl_verify_calls_eq_rrsig_count | 1032 | 1032 | True |
| 512 | alg19-full | parse_signature_calls_eq_preverify_plus_verify | 2064 | 2064 | True |
| 512 | alg19-full | parse_signed_ladder_calls_eq_2x_rrsig | 2064 | 2064 | True |
| 512 | alg19-full | ladder_cache_lookups_eq_2x_rrsig | 2064 | 2064 | True |
| 512 | alg19-full | ladder_cache_hits_eq_lookups_minus_misses | 2061 | 2061 | True |
| 512 | alg19-full | ladder_cache_misses_eq_unique_ladders | 3 | 3 | True |
| 512 | alg19-full | ladder_cache_entries_retained_eq_unique_ladders | 3 | 3 | True |
| 512 | alg19-full | condensed_candidate_ladders_examined_eq_0 | 0 | 0 | True |
| 512 | alg19-full | rrsig_full_verifications_eq_rrsig_count | 1032 | 1032 | True |
| 512 | alg19-dedup | mldsa_verify_calls_eq_op_model | 3 | 3 | True |
| 512 | alg19-dedup | mldsa_sign_calls_total_eq_op_model | 3 | 3 | True |
| 512 | alg19-dedup | proof_root_calls_eq_rrsig_count | 1032 | 1032 | True |
| 512 | alg19-dedup | mtl_preverify_calls_eq_rrsig_count | 1032 | 1032 | True |
| 512 | alg19-dedup | mtl_verify_calls_eq_rrsig_count | 1032 | 1032 | True |
| 512 | alg19-dedup | parse_signature_calls_eq_preverify_plus_verify | 2064 | 2064 | True |
| 512 | alg19-dedup | ladder_cache_misses_eq_unique_ladders | 3 | 3 | True |
| 512 | alg19-dedup | ladder_cache_entries_retained_eq_unique_ladders | 3 | 3 | True |
| 512 | alg19-dedup | condensed_candidate_ladders_examined_eq_condensed | 1029 | 1029 | True |
| 512 | alg19-dedup | parse_signed_ladder_calls_eq_2x_full | 6 | 6 | True |
| 512 | alg19-dedup | ladder_cache_lookups_eq_2x_full | 6 | 6 | True |
| 512 | alg19-dedup | rrsig_condensed_verifications_eq_condensed_rrsig_count | 1029 | 1029 | True |

No counter differed from the stated expectations.

## 256-RRset accounting (median seconds)

Exclusive additive categories; all are measured `perf_counter` timers except the residual column.

| Variant | Verify wall (measured external) | Zone parse (measured) | Canonicalise `signed_message` (measured) | Ladder parse (measured) | ML-DSA verify total (measured) | `proof_root` total (measured) | Measured additive sum | Other residual (process/startup, parse_signature, cache, harness, coverage, output) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| alg18 | 6.2712 | 0.5555 | 0.0594 | 0.0000 | 5.4556 | 0.0000 | 6.0705 | 0.2006 |
| alg19-full | 11.3182 | 0.6240 | 0.0522 | 0.0231 | 0.0320 | 10.4174 | 11.1487 | 0.1695 |
| alg19-dedup | 10.6502 | 0.1371 | 0.0527 | 0.0002 | 0.0317 | 10.2611 | 10.4828 | 0.1673 |

Nested measured components and residuals (do not add subsets to the exclusive sum above):

| Variant | ML-DSA verify total (measured) | pkey DER→PEM (measured subset) | pkeyutl verify (measured subset) | ML-DSA file/temp residual | `proof_root` total (measured) | cSHAKE128 (measured subset) | proof arithmetic residual | `mtl_verify` total (measured, overlapping reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| alg18 | 5.4556 | 2.6493 | 2.4731 | 0.3332 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| alg19-full | 0.0320 | 0.0160 | 0.0142 | 0.0018 | 10.4174 | 10.3970 | 0.0204 | 10.4428 |
| alg19-dedup | 0.0317 | 0.0158 | 0.0140 | 0.0019 | 10.2611 | 10.2420 | 0.0191 | 10.2717 |

`mtl_verify` overlaps ladder parse, proof_root and any in-verify ML-DSA verify; at 256 algorithm 19 ML-DSA verification occurs in the preverify pass, so its time is outside `mtl_verify` and inside ML-DSA verify total.

## 256/512 measured counter/timer medians

| Count | Variant | Mint sign calls | OpenSSL sign launches | Mint cSHAKE | Mint cSHAKE s | Assay verify calls | pkey convert | pkeyutl verify | Assay cSHAKE | Assay keccak_f | Assay cSHAKE s | Ladder parse calls | Ladder parse s | Proof calls | Proof s | `mtl_verify` calls | `mtl_verify` s | Ladder hits/misses/retained | Candidates | Parse full/cond | Zone parse s | Canon s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|
| 256 | alg18 | 520 | 520 | 0 | 0.0000 | 520 | 520 | 520 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 0.5555 | 0.0594 |
| 256 | alg19-full | 3 | 3 | 1035 | 2.0550 | 3 | 3 | 3 | 5138 | 10294 | 10.3970 | 1040 | 0.0231 | 520 | 10.4174 | 520 | 10.4428 | 1037/3/3 | 0 | 1040/0 | 0.6240 | 0.0522 |
| 256 | alg19-dedup | 3 | 3 | 1035 | 2.0575 | 3 | 3 | 3 | 5138 | 10294 | 10.2420 | 6 | 0.0002 | 520 | 10.2611 | 520 | 10.2717 | 3/3/3 | 517 | 6/1034 | 0.1371 | 0.0527 |
| 512 | alg18 | 1032 | 1032 | 0 | 0.0000 | 1032 | 1032 | 1032 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 1.1079 | 0.1253 |
| 512 | alg19-full | 3 | 3 | 2059 | 4.3229 | 3 | 3 | 3 | 11282 | 22582 | 22.6111 | 2064 | 0.0479 | 1032 | 22.6559 | 1032 | 22.7156 | 2061/3/3 | 0 | 2064/0 | 1.2525 | 0.1057 |
| 512 | alg19-dedup | 3 | 3 | 2059 | 4.3902 | 3 | 3 | 3 | 11282 | 22582 | 22.3897 | 6 | 0.0003 | 1032 | 22.4356 | 1032 | 22.4599 | 3/3/3 | 1029 | 6/2058 | 0.2736 | 0.1107 |

## Derived statistics coverage

`summary.json` contains min/max/mean/stdev/median/n per count/variant for every basic metric, instrumented counter and timer. Key 256/512 wall-time statistics:

| Count | Variant | Metric | Median | Min | Max | Mean | Stdev |
|---:|---|---|---:|---:|---:|---:|---:|
| 256 | alg18 | sign_wall_seconds | 3.9488 | 3.8844 | 4.0663 | 3.9647 | 0.0710 |
| 256 | alg18 | verify_wall_seconds | 6.2712 | 6.1263 | 6.4418 | 6.2521 | 0.1318 |
| 256 | alg18 | zonemd_wall_seconds | 2.3687 | 2.3418 | 2.3820 | 2.3644 | 0.0165 |
| 256 | alg18 | verify_peak_rss_kib | 30296.0000 | 30120.0000 | 30320.0000 | 30236.0000 | 100.8762 |
| 256 | alg19-full | sign_wall_seconds | 2.4389 | 2.4235 | 2.4488 | 2.4382 | 0.0101 |
| 256 | alg19-full | verify_wall_seconds | 11.3182 | 11.1076 | 11.5420 | 11.3383 | 0.1589 |
| 256 | alg19-full | zonemd_wall_seconds | 2.6994 | 2.6861 | 2.7996 | 2.7205 | 0.0470 |
| 256 | alg19-full | verify_peak_rss_kib | 30720.0000 | 30548.0000 | 30772.0000 | 30670.4000 | 106.1923 |
| 256 | alg19-dedup | sign_wall_seconds | 2.4359 | 2.4085 | 2.4718 | 2.4374 | 0.0294 |
| 256 | alg19-dedup | verify_wall_seconds | 10.6502 | 10.4757 | 10.8233 | 10.6219 | 0.1414 |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4600 | 0.4523 | 0.4960 | 0.4683 | 0.0178 |
| 256 | alg19-dedup | verify_peak_rss_kib | 27680.0000 | 27660.0000 | 27772.0000 | 27693.6000 | 44.5960 |
| 512 | alg18 | sign_wall_seconds | 7.8607 | 7.5730 | 7.9466 | 7.7935 | 0.1956 |
| 512 | alg18 | verify_wall_seconds | 12.3624 | 12.3592 | 12.6469 | 12.4562 | 0.1652 |
| 512 | alg18 | zonemd_wall_seconds | 4.7388 | 4.6939 | 4.7714 | 4.7347 | 0.0389 |
| 512 | alg18 | verify_peak_rss_kib | 33964.0000 | 33816.0000 | 34008.0000 | 33929.3333 | 100.5850 |
| 512 | alg19-full | sign_wall_seconds | 4.9342 | 4.8489 | 5.0230 | 4.9353 | 0.0871 |
| 512 | alg19-full | verify_wall_seconds | 24.3688 | 24.2850 | 24.4668 | 24.3735 | 0.0910 |
| 512 | alg19-full | zonemd_wall_seconds | 5.3567 | 5.3271 | 5.6744 | 5.4527 | 0.1925 |
| 512 | alg19-full | verify_peak_rss_kib | 34884.0000 | 34872.0000 | 35072.0000 | 34942.6667 | 112.1665 |
| 512 | alg19-dedup | sign_wall_seconds | 4.9726 | 4.8225 | 5.0033 | 4.9328 | 0.0967 |
| 512 | alg19-dedup | verify_wall_seconds | 23.1293 | 22.8110 | 23.3746 | 23.1050 | 0.2826 |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8588 | 0.8571 | 0.8595 | 0.8585 | 0.0013 |
| 512 | alg19-dedup | verify_peak_rss_kib | 28880.0000 | 28600.0000 | 28960.0000 | 28813.3333 | 189.0326 |

## Notes

- All counters are instrumented inside the copied toolkit; raw counter JSON is embedded in each raw record.
- Timers use time.perf_counter; nested timers overlap and are marked measured subset or residual.
- Accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code.
- verify_peak_rss_kib is Assay peak RSS from /usr/bin/time -f %M, matching tools/measure-mtl.py.
