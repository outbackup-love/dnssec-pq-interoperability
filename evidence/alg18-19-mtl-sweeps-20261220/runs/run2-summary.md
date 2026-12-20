# Instrumented algorithm 18/19 MTL sweep

Toolkit: alg19-public-clone HEAD commit 2a4c617 (Release 0.3.25), instrumented copies only; generated 2026-12-20T09:46:54Z; Python 3.13.18; OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025).

Counts: 1, 16, 64, 256, 512; variants: alg18, alg19-full, alg19-dedup. Each count/variant ran one unrecorded warm-up then 5 recorded repeats (3 for 512). Variant order was shuffled per repeat with seeded random.Random; order seeds and orders are in `raw/order.json` and every raw record. Master seed 2026122002. at-time 20261220000000, draft 07 for algorithm 19, profile complete, dual ZONEMD SHA-384+SHA-512.

## Medians per count/variant

| Count | Variant | Runs | Sign s | Verify s | ZONEMD s | Peak RSS KiB | Zone bytes | RRSIG payload bytes | RRSIGs | Full/Cond | Unique ladders | Sign ops | Verify ops | Verify ok | ZONEMD ok |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|
| 1 | alg18 | 5 | 0.1918 | 0.2326 | 0.1152 | 26524 | 37634 | 24200 | 10 | 10/0 | 0 | 10 | 10 | True | True |
| 1 | alg19-full | 5 | 0.2014 | 0.2539 | 0.1203 | 26708 | 40106 | 26064 | 10 | 10/0 | 3 | 3 | 3 | True | True |
| 1 | alg19-dedup | 5 | 0.1998 | 0.2405 | 0.0887 | 26524 | 16866 | 8620 | 10 | 3/7 | 3 | 3 | 3 | True | True |
| 16 | alg18 | 5 | 0.4197 | 0.5883 | 0.2501 | 26712 | 139221 | 96800 | 40 | 40/0 | 0 | 40 | 40 | True | True |
| 16 | alg19-full | 5 | 0.3363 | 0.6451 | 0.2712 | 26908 | 153933 | 107872 | 40 | 40/0 | 3 | 3 | 3 | True | True |
| 16 | alg19-dedup | 5 | 0.3272 | 0.6142 | 0.1077 | 26512 | 27837 | 13300 | 40 | 3/37 | 3 | 3 | 3 | True | True |
| 64 | alg18 | 5 | 1.1232 | 1.7197 | 0.6779 | 27464 | 464325 | 329120 | 136 | 136/0 | 0 | 136 | 136 | True | True |
| 64 | alg19-full | 5 | 0.7526 | 2.4480 | 0.7615 | 27508 | 521917 | 372320 | 136 | 136/0 | 3 | 3 | 3 | True | True |
| 64 | alg19-dedup | 5 | 0.7503 | 2.3009 | 0.1766 | 26708 | 68653 | 32372 | 136 | 3/133 | 3 | 3 | 3 | True | True |
| 256 | alg18 | 5 | 4.0503 | 6.3586 | 2.3930 | 30128 | 1764894 | 1258400 | 520 | 520/0 | 0 | 520 | 520 | True | True |
| 256 | alg19-full | 5 | 2.4480 | 11.2960 | 2.7185 | 30564 | 2010902 | 1442400 | 520 | 520/0 | 3 | 3 | 3 | True | True |
| 256 | alg19-dedup | 5 | 2.4822 | 10.7069 | 0.4594 | 27488 | 248966 | 120948 | 520 | 3/517 | 3 | 3 | 3 | True | True |
| 512 | alg18 | 3 | 7.8502 | 12.4111 | 4.7053 | 34000 | 3498926 | 2497440 | 1032 | 1032/0 | 0 | 1032 | 1032 | True | True |
| 512 | alg19-full | 3 | 4.9482 | 23.8606 | 5.3375 | 34872 | 4009126 | 2880096 | 1032 | 1032/0 | 3 | 3 | 3 | True | True |
| 512 | alg19-dedup | 3 | 4.9213 | 23.5546 | 0.8633 | 28780 | 502294 | 249972 | 1032 | 3/1029 | 3 | 3 | 3 | True | True |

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
| alg18 | 6.3586 | 0.5612 | 0.0597 | 0.0000 | 5.5314 | 0.0000 | 6.1523 | 0.2063 |
| alg19-full | 11.2960 | 0.6287 | 0.0545 | 0.0241 | 0.0337 | 10.3538 | 11.0947 | 0.2013 |
| alg19-dedup | 10.7069 | 0.1374 | 0.0560 | 0.0003 | 0.0344 | 10.2888 | 10.5169 | 0.1900 |

Nested measured components and residuals (do not add subsets to the exclusive sum above):

| Variant | ML-DSA verify total (measured) | pkey DER→PEM (measured subset) | pkeyutl verify (measured subset) | ML-DSA file/temp residual | `proof_root` total (measured) | cSHAKE128 (measured subset) | proof arithmetic residual | `mtl_verify` total (measured, overlapping reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| alg18 | 5.5314 | 2.7056 | 2.5197 | 0.3061 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| alg19-full | 0.0337 | 0.0167 | 0.0149 | 0.0020 | 10.3538 | 10.3332 | 0.0207 | 10.3821 |
| alg19-dedup | 0.0344 | 0.0174 | 0.0150 | 0.0020 | 10.2888 | 10.2684 | 0.0204 | 10.3007 |

`mtl_verify` overlaps ladder parse, proof_root and any in-verify ML-DSA verify; at 256 algorithm 19 ML-DSA verification occurs in the preverify pass, so its time is outside `mtl_verify` and inside ML-DSA verify total.

## 256/512 measured counter/timer medians

| Count | Variant | Mint sign calls | OpenSSL sign launches | Mint cSHAKE | Mint cSHAKE s | Assay verify calls | pkey convert | pkeyutl verify | Assay cSHAKE | Assay keccak_f | Assay cSHAKE s | Ladder parse calls | Ladder parse s | Proof calls | Proof s | `mtl_verify` calls | `mtl_verify` s | Ladder hits/misses/retained | Candidates | Parse full/cond | Zone parse s | Canon s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|
| 256 | alg18 | 520 | 520 | 0 | 0.0000 | 520 | 520 | 520 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 0.5612 | 0.0597 |
| 256 | alg19-full | 3 | 3 | 1035 | 2.0659 | 3 | 3 | 3 | 5138 | 10294 | 10.3332 | 1040 | 0.0241 | 520 | 10.3538 | 520 | 10.3821 | 1037/3/3 | 0 | 1040/0 | 0.6287 | 0.0545 |
| 256 | alg19-dedup | 3 | 3 | 1035 | 2.0914 | 3 | 3 | 3 | 5138 | 10294 | 10.2684 | 6 | 0.0003 | 520 | 10.2888 | 520 | 10.3007 | 3/3/3 | 517 | 6/1034 | 0.1374 | 0.0560 |
| 512 | alg18 | 1032 | 1032 | 0 | 0.0000 | 1032 | 1032 | 1032 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 1.1181 | 0.1305 |
| 512 | alg19-full | 3 | 3 | 2059 | 4.3307 | 3 | 3 | 3 | 11282 | 22582 | 22.1074 | 2064 | 0.0462 | 1032 | 22.1508 | 1032 | 22.2065 | 2061/3/3 | 0 | 2064/0 | 1.2473 | 0.1057 |
| 512 | alg19-dedup | 3 | 3 | 2059 | 4.3494 | 3 | 3 | 3 | 11282 | 22582 | 22.7945 | 6 | 0.0003 | 1032 | 22.8393 | 1032 | 22.8637 | 3/3/3 | 1029 | 6/2058 | 0.2730 | 0.1101 |

## Derived statistics coverage

`summary.json` contains min/max/mean/stdev/median/n per count/variant for every basic metric, instrumented counter and timer. Key 256/512 wall-time statistics:

| Count | Variant | Metric | Median | Min | Max | Mean | Stdev |
|---:|---|---|---:|---:|---:|---:|---:|
| 256 | alg18 | sign_wall_seconds | 4.0503 | 3.9052 | 4.0908 | 4.0195 | 0.0727 |
| 256 | alg18 | verify_wall_seconds | 6.3586 | 6.1864 | 6.5459 | 6.3662 | 0.1691 |
| 256 | alg18 | zonemd_wall_seconds | 2.3930 | 2.3748 | 2.4008 | 2.3895 | 0.0098 |
| 256 | alg18 | verify_peak_rss_kib | 30128.0000 | 30100.0000 | 30328.0000 | 30198.4000 | 110.0036 |
| 256 | alg19-full | sign_wall_seconds | 2.4480 | 2.4164 | 2.5032 | 2.4534 | 0.0354 |
| 256 | alg19-full | verify_wall_seconds | 11.2960 | 11.0037 | 11.4582 | 11.2580 | 0.1694 |
| 256 | alg19-full | zonemd_wall_seconds | 2.7185 | 2.6896 | 2.8251 | 2.7457 | 0.0633 |
| 256 | alg19-full | verify_peak_rss_kib | 30564.0000 | 30524.0000 | 30932.0000 | 30643.2000 | 169.3375 |
| 256 | alg19-dedup | sign_wall_seconds | 2.4822 | 2.4102 | 2.5737 | 2.4806 | 0.0601 |
| 256 | alg19-dedup | verify_wall_seconds | 10.7069 | 10.6463 | 10.9262 | 10.7431 | 0.1079 |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4594 | 0.4510 | 0.4764 | 0.4623 | 0.0099 |
| 256 | alg19-dedup | verify_peak_rss_kib | 27488.0000 | 27488.0000 | 27672.0000 | 27559.2000 | 97.5869 |
| 512 | alg18 | sign_wall_seconds | 7.8502 | 7.8381 | 7.9439 | 7.8774 | 0.0579 |
| 512 | alg18 | verify_wall_seconds | 12.4111 | 12.3761 | 12.5383 | 12.4418 | 0.0854 |
| 512 | alg18 | zonemd_wall_seconds | 4.7053 | 4.6619 | 4.7338 | 4.7004 | 0.0362 |
| 512 | alg18 | verify_peak_rss_kib | 34000.0000 | 33964.0000 | 34176.0000 | 34046.6667 | 113.4431 |
| 512 | alg19-full | sign_wall_seconds | 4.9482 | 4.8251 | 4.9796 | 4.9176 | 0.0817 |
| 512 | alg19-full | verify_wall_seconds | 23.8606 | 23.7654 | 24.1637 | 23.9299 | 0.2080 |
| 512 | alg19-full | zonemd_wall_seconds | 5.3375 | 5.3176 | 5.4906 | 5.3819 | 0.0946 |
| 512 | alg19-full | verify_peak_rss_kib | 34872.0000 | 34836.0000 | 35036.0000 | 34914.6667 | 106.6083 |
| 512 | alg19-dedup | sign_wall_seconds | 4.9213 | 4.8649 | 4.9557 | 4.9140 | 0.0458 |
| 512 | alg19-dedup | verify_wall_seconds | 23.5546 | 23.0317 | 24.0678 | 23.5514 | 0.5180 |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8633 | 0.8581 | 0.8782 | 0.8665 | 0.0104 |
| 512 | alg19-dedup | verify_peak_rss_kib | 28780.0000 | 28764.0000 | 28836.0000 | 28793.3333 | 37.8065 |

## Notes

- All counters are instrumented inside the copied toolkit; raw counter JSON is embedded in each raw record.
- Timers use time.perf_counter; nested timers overlap and are marked measured subset or residual.
- Accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code.
- verify_peak_rss_kib is Assay peak RSS from /usr/bin/time -f %M, matching tools/measure-mtl.py.
## Run 1 vs run 2 comparison and combined statistics (256, 512)

Run 1 records read read-only from `<workdir>/instrumented/raw/records.jsonl`. Counter agreement across run 1 and run 2: **ALL AGREE**. Consistency of medians: timers/wall/RSS flagged when relative median shift exceeds 5%; counters must be exactly equal.

| Count | Variant | Run 1 runs | Run 2 runs | Counters agree |
|---:|---|---:|---:|---|
| 256 | alg18 | 5 | 5 | True |
| 256 | alg19-dedup | 5 | 5 | True |
| 256 | alg19-full | 5 | 5 | True |
| 512 | alg18 | 3 | 3 | True |
| 512 | alg19-dedup | 3 | 3 | True |
| 512 | alg19-full | 3 | 3 | True |

### Median consistency and differences

| Count | Variant | Metric | Run 1 median | Run 2 median | Combined median | Diff (run2-run1) | Rel diff | Consistent |
|---:|---|---|---:|---:|---:|---:|---:|---|
| 256 | alg18 | sign_wall_seconds | 4.0068 | 4.0503 | 4.0179 | +0.0435 | +1.08% | True |
| 256 | alg18 | verify_wall_seconds | 6.3689 | 6.3586 | 6.3638 | -0.0103 | -0.16% | True |
| 256 | alg18 | zonemd_wall_seconds | 2.4103 | 2.3930 | 2.3970 | -0.0174 | -0.72% | True |
| 256 | alg18 | verify_peak_rss_kib | 30328.0000 | 30128.0000 | 30320.0000 | -200.0000 | -0.66% | True |
| 256 | alg18 | mint_ml_dsa_sign_calls_total | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg18 | mint_openssl_sign_subprocess_launches | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg18 | assay_mldsa_verify_calls | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg18 | assay_mldsa_pkey_convert_calls | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg18 | assay_mldsa_pkeyutl_verify_calls | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg18 | assay_mldsa_verify_seconds | 5.5822 | 5.5314 | 5.5484 | -0.0508 | -0.91% | True |
| 256 | alg18 | assay_assay_parse_zone_seconds | 0.5598 | 0.5612 | 0.5609 | +0.0014 | +0.25% | True |
| 256 | alg18 | assay_signed_message_seconds | 0.0607 | 0.0597 | 0.0603 | -0.0010 | -1.62% | True |
| 256 | alg19-full | sign_wall_seconds | 2.4880 | 2.4480 | 2.4721 | -0.0400 | -1.61% | True |
| 256 | alg19-full | verify_wall_seconds | 11.4699 | 11.2960 | 11.4363 | -0.1738 | -1.52% | True |
| 256 | alg19-full | zonemd_wall_seconds | 2.7200 | 2.7185 | 2.7193 | -0.0015 | -0.06% | True |
| 256 | alg19-full | verify_peak_rss_kib | 30564.0000 | 30564.0000 | 30564.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | mint_ml_dsa_sign_calls_total | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | mint_openssl_sign_subprocess_launches | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | mint_cshake128_calls_total | 1035.0000 | 1035.0000 | 1035.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | mint_cshake128_seconds | 2.0887 | 2.0659 | 2.0811 | -0.0228 | -1.09% | True |
| 256 | alg19-full | assay_mldsa_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_mldsa_pkey_convert_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_mldsa_pkeyutl_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_cshake128_calls_total | 5138.0000 | 5138.0000 | 5138.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_keccak_f_calls | 10294.0000 | 10294.0000 | 10294.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_cshake128_seconds | 10.5329 | 10.3332 | 10.4657 | -0.1998 | -1.90% | True |
| 256 | alg19-full | assay_proof_root_calls | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_proof_root_seconds | 10.5537 | 10.3538 | 10.4869 | -0.1999 | -1.89% | True |
| 256 | alg19-full | assay_mtl_verify_calls | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_mtl_verify_seconds | 10.5815 | 10.3821 | 10.5138 | -0.1994 | -1.88% | True |
| 256 | alg19-full | assay_parse_signed_ladder_calls | 1040.0000 | 1040.0000 | 1040.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_parse_signed_ladder_seconds | 0.0241 | 0.0241 | 0.0241 | -0.0000 | -0.02% | True |
| 256 | alg19-full | assay_mldsa_verify_seconds | 0.0340 | 0.0337 | 0.0337 | -0.0003 | -0.97% | True |
| 256 | alg19-full | assay_assay_parse_zone_seconds | 0.6535 | 0.6287 | 0.6336 | -0.0247 | -3.78% | True |
| 256 | alg19-full | assay_signed_message_seconds | 0.0548 | 0.0545 | 0.0545 | -0.0004 | -0.73% | True |
| 256 | alg19-full | assay_ladder_cache_hits | 1037.0000 | 1037.0000 | 1037.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_ladder_cache_misses | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_ladder_cache_entries_retained | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-full | assay_parse_signature_full_calls | 1040.0000 | 1040.0000 | 1040.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | sign_wall_seconds | 2.4186 | 2.4822 | 2.4356 | +0.0636 | +2.63% | True |
| 256 | alg19-dedup | verify_wall_seconds | 10.7815 | 10.7069 | 10.7239 | -0.0746 | -0.69% | True |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4675 | 0.4594 | 0.4653 | -0.0081 | -1.74% | True |
| 256 | alg19-dedup | verify_peak_rss_kib | 27676.0000 | 27488.0000 | 27666.0000 | -188.0000 | -0.68% | True |
| 256 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | mint_cshake128_calls_total | 1035.0000 | 1035.0000 | 1035.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | mint_cshake128_seconds | 2.0487 | 2.0914 | 2.0665 | +0.0427 | +2.08% | True |
| 256 | alg19-dedup | assay_mldsa_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_mldsa_pkey_convert_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_mldsa_pkeyutl_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_cshake128_calls_total | 5138.0000 | 5138.0000 | 5138.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_keccak_f_calls | 10294.0000 | 10294.0000 | 10294.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_cshake128_seconds | 10.3612 | 10.2684 | 10.2946 | -0.0928 | -0.90% | True |
| 256 | alg19-dedup | assay_proof_root_calls | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_proof_root_seconds | 10.3821 | 10.2888 | 10.3150 | -0.0933 | -0.90% | True |
| 256 | alg19-dedup | assay_mtl_verify_calls | 520.0000 | 520.0000 | 520.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_mtl_verify_seconds | 10.3933 | 10.3007 | 10.3265 | -0.0925 | -0.89% | True |
| 256 | alg19-dedup | assay_parse_signed_ladder_calls | 6.0000 | 6.0000 | 6.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0002 | 0.0003 | 0.0002 | +0.0001 | +38.03% | False |
| 256 | alg19-dedup | assay_mldsa_verify_seconds | 0.0318 | 0.0344 | 0.0327 | +0.0026 | +8.12% | False |
| 256 | alg19-dedup | assay_assay_parse_zone_seconds | 0.1372 | 0.1374 | 0.1373 | +0.0001 | +0.10% | True |
| 256 | alg19-dedup | assay_signed_message_seconds | 0.0535 | 0.0560 | 0.0548 | +0.0025 | +4.65% | True |
| 256 | alg19-dedup | assay_ladder_cache_hits | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_ladder_cache_misses | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_ladder_cache_entries_retained | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_condensed_candidate_ladders_examined | 517.0000 | 517.0000 | 517.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_parse_signature_full_calls | 6.0000 | 6.0000 | 6.0000 | +0.0000 | +0.00% | True |
| 256 | alg19-dedup | assay_parse_signature_condensed_calls | 1034.0000 | 1034.0000 | 1034.0000 | +0.0000 | +0.00% | True |
| 512 | alg18 | sign_wall_seconds | 7.8293 | 7.8502 | 7.8442 | +0.0209 | +0.27% | True |
| 512 | alg18 | verify_wall_seconds | 12.2378 | 12.4111 | 12.3936 | +0.1733 | +1.42% | True |
| 512 | alg18 | zonemd_wall_seconds | 4.6828 | 4.7053 | 4.6939 | +0.0225 | +0.48% | True |
| 512 | alg18 | verify_peak_rss_kib | 33984.0000 | 34000.0000 | 33986.0000 | +16.0000 | +0.05% | True |
| 512 | alg18 | mint_ml_dsa_sign_calls_total | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg18 | mint_openssl_sign_subprocess_launches | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg18 | assay_mldsa_verify_calls | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg18 | assay_mldsa_pkey_convert_calls | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg18 | assay_mldsa_pkeyutl_verify_calls | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg18 | assay_mldsa_verify_seconds | 10.7942 | 10.9318 | 10.9085 | +0.1376 | +1.27% | True |
| 512 | alg18 | assay_assay_parse_zone_seconds | 1.1077 | 1.1181 | 1.1084 | +0.0104 | +0.94% | True |
| 512 | alg18 | assay_signed_message_seconds | 0.1223 | 0.1305 | 0.1285 | +0.0083 | +6.77% | False |
| 512 | alg19-full | sign_wall_seconds | 4.8686 | 4.9482 | 4.8867 | +0.0796 | +1.63% | True |
| 512 | alg19-full | verify_wall_seconds | 24.8790 | 23.8606 | 24.1005 | -1.0184 | -4.09% | True |
| 512 | alg19-full | zonemd_wall_seconds | 5.3580 | 5.3375 | 5.3478 | -0.0205 | -0.38% | True |
| 512 | alg19-full | verify_peak_rss_kib | 35052.0000 | 34872.0000 | 34960.0000 | -180.0000 | -0.51% | True |
| 512 | alg19-full | mint_ml_dsa_sign_calls_total | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | mint_openssl_sign_subprocess_launches | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | mint_cshake128_calls_total | 2059.0000 | 2059.0000 | 2059.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | mint_cshake128_seconds | 4.2614 | 4.3307 | 4.2717 | +0.0693 | +1.63% | True |
| 512 | alg19-full | assay_mldsa_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_mldsa_pkey_convert_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_mldsa_pkeyutl_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_cshake128_calls_total | 11282.0000 | 11282.0000 | 11282.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_keccak_f_calls | 22582.0000 | 22582.0000 | 22582.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_cshake128_seconds | 23.1374 | 22.1074 | 22.3714 | -1.0299 | -4.45% | True |
| 512 | alg19-full | assay_proof_root_calls | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_proof_root_seconds | 23.1810 | 22.1508 | 22.4158 | -1.0302 | -4.44% | True |
| 512 | alg19-full | assay_mtl_verify_calls | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_mtl_verify_seconds | 23.2385 | 22.2065 | 22.4657 | -1.0320 | -4.44% | True |
| 512 | alg19-full | assay_parse_signed_ladder_calls | 2064.0000 | 2064.0000 | 2064.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_parse_signed_ladder_seconds | 0.0459 | 0.0462 | 0.0461 | +0.0003 | +0.71% | True |
| 512 | alg19-full | assay_mldsa_verify_seconds | 0.0362 | 0.0360 | 0.0361 | -0.0002 | -0.56% | True |
| 512 | alg19-full | assay_assay_parse_zone_seconds | 1.2495 | 1.2473 | 1.2482 | -0.0022 | -0.18% | True |
| 512 | alg19-full | assay_signed_message_seconds | 0.1035 | 0.1057 | 0.1048 | +0.0022 | +2.13% | True |
| 512 | alg19-full | assay_ladder_cache_hits | 2061.0000 | 2061.0000 | 2061.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_ladder_cache_misses | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_ladder_cache_entries_retained | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-full | assay_parse_signature_full_calls | 2064.0000 | 2064.0000 | 2064.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | sign_wall_seconds | 4.8799 | 4.9213 | 4.9004 | +0.0414 | +0.85% | True |
| 512 | alg19-dedup | verify_wall_seconds | 23.2044 | 23.5546 | 23.3275 | +0.3502 | +1.51% | True |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8632 | 0.8633 | 0.8632 | +0.0001 | +0.01% | True |
| 512 | alg19-dedup | verify_peak_rss_kib | 28772.0000 | 28780.0000 | 28776.0000 | +8.0000 | +0.03% | True |
| 512 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | mint_cshake128_calls_total | 2059.0000 | 2059.0000 | 2059.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | mint_cshake128_seconds | 4.3129 | 4.3494 | 4.3311 | +0.0364 | +0.84% | True |
| 512 | alg19-dedup | assay_mldsa_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_mldsa_pkey_convert_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_mldsa_pkeyutl_verify_calls | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_cshake128_calls_total | 11282.0000 | 11282.0000 | 11282.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_keccak_f_calls | 22582.0000 | 22582.0000 | 22582.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_cshake128_seconds | 22.4867 | 22.7945 | 22.5992 | +0.3078 | +1.37% | True |
| 512 | alg19-dedup | assay_proof_root_calls | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_proof_root_seconds | 22.5301 | 22.8393 | 22.6426 | +0.3092 | +1.37% | True |
| 512 | alg19-dedup | assay_mtl_verify_calls | 1032.0000 | 1032.0000 | 1032.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_mtl_verify_seconds | 22.5521 | 22.8637 | 22.6656 | +0.3116 | +1.38% | True |
| 512 | alg19-dedup | assay_parse_signed_ladder_calls | 6.0000 | 6.0000 | 6.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0002 | 0.0003 | 0.0003 | +0.0001 | +24.43% | False |
| 512 | alg19-dedup | assay_mldsa_verify_seconds | 0.0360 | 0.0349 | 0.0354 | -0.0011 | -3.01% | True |
| 512 | alg19-dedup | assay_assay_parse_zone_seconds | 0.2753 | 0.2730 | 0.2750 | -0.0023 | -0.85% | True |
| 512 | alg19-dedup | assay_signed_message_seconds | 0.1070 | 0.1101 | 0.1092 | +0.0031 | +2.87% | True |
| 512 | alg19-dedup | assay_ladder_cache_hits | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_ladder_cache_misses | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_ladder_cache_entries_retained | 3.0000 | 3.0000 | 3.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_condensed_candidate_ladders_examined | 1029.0000 | 1029.0000 | 1029.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_parse_signature_full_calls | 6.0000 | 6.0000 | 6.0000 | +0.0000 | +0.00% | True |
| 512 | alg19-dedup | assay_parse_signature_condensed_calls | 2058.0000 | 2058.0000 | 2058.0000 | +0.0000 | +0.00% | True |

Differences beyond tolerance:
- 256/alg19-dedup assay_parse_signed_ladder_seconds: run1 median 0.0002 vs run2 median 0.0003 (+38.03%).
- 256/alg19-dedup assay_mldsa_verify_seconds: run1 median 0.0318 vs run2 median 0.0344 (+8.12%).
- 512/alg18 assay_signed_message_seconds: run1 median 0.1223 vs run2 median 0.1305 (+6.77%).
- 512/alg19-dedup assay_parse_signed_ladder_seconds: run1 median 0.0002 vs run2 median 0.0003 (+24.43%).

### Combined (run 1 + run 2) derived statistics at 256 and 512

Table columns: median | min | max | mean | stdev. `Combined` pools raw records from both runs; `run2 alone` is this sweep only.

| Count | Variant | Metric | Run 2 alone (median \| min \| max \| mean \| stdev) | Combined (median \| min \| max \| mean \| stdev) |
|---:|---|---|---|---|
| 256 | alg18 | sign_wall_seconds | 4.0503 | 3.9052 | 4.0908 | 4.0195 | 0.0727 | 4.0179 | 3.8394 | 4.3660 | 4.0274 | 0.1416 |
| 256 | alg18 | verify_wall_seconds | 6.3586 | 6.1864 | 6.5459 | 6.3662 | 0.1691 | 6.3638 | 6.1616 | 6.8777 | 6.3946 | 0.2146 |
| 256 | alg18 | zonemd_wall_seconds | 2.3930 | 2.3748 | 2.4008 | 2.3895 | 0.0098 | 2.3970 | 2.3748 | 2.4131 | 2.3973 | 0.0126 |
| 256 | alg18 | verify_peak_rss_kib | 30128 | 30100 | 30328 | 30198 | 110 | 30320 | 30100 | 30328 | 30262 | 99 |
| 256 | alg18 | mint_ml_dsa_sign_calls_total | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg18 | mint_openssl_sign_subprocess_launches | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg18 | assay_mldsa_verify_calls | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg18 | assay_mldsa_pkey_convert_calls | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg18 | assay_mldsa_pkeyutl_verify_calls | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg18 | assay_mldsa_verify_seconds | 5.5314 | 5.3997 | 5.7269 | 5.5294 | 0.1307 | 5.5484 | 5.3682 | 6.0710 | 5.5740 | 0.2046 |
| 256 | alg18 | assay_assay_parse_zone_seconds | 0.5612 | 0.5546 | 0.5623 | 0.5600 | 0.0031 | 0.5609 | 0.5546 | 0.5932 | 0.5636 | 0.0110 |
| 256 | alg18 | assay_signed_message_seconds | 0.0597 | 0.0582 | 0.0638 | 0.0601 | 0.0021 | 0.0603 | 0.0582 | 0.0780 | 0.0626 | 0.0060 |
| 256 | alg19-full | sign_wall_seconds | 2.4480 | 2.4164 | 2.5032 | 2.4534 | 0.0354 | 2.4721 | 2.4164 | 2.5032 | 2.4688 | 0.0300 |
| 256 | alg19-full | verify_wall_seconds | 11.2960 | 11.0037 | 11.4582 | 11.2580 | 0.1694 | 11.4363 | 11.0037 | 11.6857 | 11.3803 | 0.1850 |
| 256 | alg19-full | zonemd_wall_seconds | 2.7185 | 2.6896 | 2.8251 | 2.7457 | 0.0633 | 2.7193 | 2.6777 | 2.8251 | 2.7304 | 0.0477 |
| 256 | alg19-full | verify_peak_rss_kib | 30564 | 30524 | 30932 | 30643 | 169 | 30564 | 30520 | 30932 | 30636 | 138 |
| 256 | alg19-full | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-full | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-full | mint_cshake128_calls_total | 1035 | 1035 | 1035 | 1035 | 0 | 1035 | 1035 | 1035 | 1035 | 0 |
| 256 | alg19-full | mint_cshake128_seconds | 2.0659 | 2.0309 | 2.1128 | 2.0653 | 0.0307 | 2.0811 | 2.0309 | 2.1128 | 2.0774 | 0.0250 |
| 256 | alg19-full | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-full | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-full | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-full | assay_cshake128_calls_total | 5138 | 5138 | 5138 | 5138 | 0 | 5138 | 5138 | 5138 | 5138 | 0 |
| 256 | alg19-full | assay_keccak_f_calls | 10294 | 10294 | 10294 | 10294 | 0 | 10294 | 10294 | 10294 | 10294 | 0 |
| 256 | alg19-full | assay_cshake128_seconds | 10.3332 | 10.0649 | 10.5005 | 10.3082 | 0.1611 | 10.4657 | 10.0649 | 10.7077 | 10.4251 | 0.1763 |
| 256 | alg19-full | assay_proof_root_calls | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg19-full | assay_proof_root_seconds | 10.3538 | 10.0845 | 10.5211 | 10.3287 | 0.1614 | 10.4869 | 10.0845 | 10.7285 | 10.4459 | 0.1766 |
| 256 | alg19-full | assay_mtl_verify_calls | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg19-full | assay_mtl_verify_seconds | 10.3821 | 10.1107 | 10.5471 | 10.3555 | 0.1614 | 10.5138 | 10.1107 | 10.7554 | 10.4728 | 0.1767 |
| 256 | alg19-full | assay_parse_signed_ladder_calls | 1040 | 1040 | 1040 | 1040 | 0 | 1040 | 1040 | 1040 | 1040 | 0 |
| 256 | alg19-full | assay_parse_signed_ladder_seconds | 0.0241 | 0.0237 | 0.0247 | 0.0241 | 0.0004 | 0.0241 | 0.0237 | 0.0247 | 0.0241 | 0.0003 |
| 256 | alg19-full | assay_mldsa_verify_seconds | 0.0337 | 0.0328 | 0.0354 | 0.0338 | 0.0010 | 0.0337 | 0.0328 | 0.0354 | 0.0339 | 0.0008 |
| 256 | alg19-full | assay_assay_parse_zone_seconds | 0.6287 | 0.6222 | 0.6450 | 0.6314 | 0.0086 | 0.6336 | 0.6172 | 0.6650 | 0.6387 | 0.0165 |
| 256 | alg19-full | assay_signed_message_seconds | 0.0545 | 0.0533 | 0.0568 | 0.0547 | 0.0013 | 0.0545 | 0.0533 | 0.0568 | 0.0547 | 0.0010 |
| 256 | alg19-full | assay_ladder_cache_hits | 1037 | 1037 | 1037 | 1037 | 0 | 1037 | 1037 | 1037 | 1037 | 0 |
| 256 | alg19-full | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-full | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-full | assay_parse_signature_full_calls | 1040 | 1040 | 1040 | 1040 | 0 | 1040 | 1040 | 1040 | 1040 | 0 |
| 256 | alg19-dedup | sign_wall_seconds | 2.4822 | 2.4102 | 2.5737 | 2.4806 | 0.0601 | 2.4356 | 2.3773 | 2.5737 | 2.4472 | 0.0563 |
| 256 | alg19-dedup | verify_wall_seconds | 10.7069 | 10.6463 | 10.9262 | 10.7431 | 0.1079 | 10.7239 | 10.4678 | 11.0838 | 10.7660 | 0.1753 |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4594 | 0.4510 | 0.4764 | 0.4623 | 0.0099 | 0.4653 | 0.4510 | 0.4764 | 0.4648 | 0.0083 |
| 256 | alg19-dedup | verify_peak_rss_kib | 27488 | 27488 | 27672 | 27559 | 98 | 27666 | 27488 | 27772 | 27610 | 108 |
| 256 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | mint_cshake128_calls_total | 1035 | 1035 | 1035 | 1035 | 0 | 1035 | 1035 | 1035 | 1035 | 0 |
| 256 | alg19-dedup | mint_cshake128_seconds | 2.0914 | 2.0457 | 2.1272 | 2.0936 | 0.0320 | 2.0665 | 2.0248 | 2.1272 | 2.0719 | 0.0337 |
| 256 | alg19-dedup | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | assay_cshake128_calls_total | 5138 | 5138 | 5138 | 5138 | 0 | 5138 | 5138 | 5138 | 5138 | 0 |
| 256 | alg19-dedup | assay_keccak_f_calls | 10294 | 10294 | 10294 | 10294 | 0 | 10294 | 10294 | 10294 | 10294 | 0 |
| 256 | alg19-dedup | assay_cshake128_seconds | 10.2684 | 10.1701 | 10.4874 | 10.2984 | 0.1187 | 10.2946 | 10.0523 | 10.6691 | 10.3304 | 0.1773 |
| 256 | alg19-dedup | assay_proof_root_calls | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg19-dedup | assay_proof_root_seconds | 10.2888 | 10.1901 | 10.5091 | 10.3190 | 0.1193 | 10.3150 | 10.0724 | 10.6886 | 10.3509 | 0.1772 |
| 256 | alg19-dedup | assay_mtl_verify_calls | 520 | 520 | 520 | 520 | 0 | 520 | 520 | 520 | 520 | 0 |
| 256 | alg19-dedup | assay_mtl_verify_seconds | 10.3007 | 10.2021 | 10.5211 | 10.3308 | 0.1193 | 10.3265 | 10.0836 | 10.6995 | 10.3625 | 0.1772 |
| 256 | alg19-dedup | assay_parse_signed_ladder_calls | 6 | 6 | 6 | 6 | 0 | 6 | 6 | 6 | 6 | 0 |
| 256 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0003 | 0.0002 | 0.0003 | 0.0003 | 0.0000 | 0.0002 | 0.0002 | 0.0003 | 0.0002 | 0.0000 |
| 256 | alg19-dedup | assay_mldsa_verify_seconds | 0.0344 | 0.0326 | 0.0356 | 0.0343 | 0.0013 | 0.0327 | 0.0312 | 0.0356 | 0.0331 | 0.0016 |
| 256 | alg19-dedup | assay_assay_parse_zone_seconds | 0.1374 | 0.1359 | 0.1396 | 0.1374 | 0.0016 | 0.1373 | 0.1347 | 0.1482 | 0.1382 | 0.0039 |
| 256 | alg19-dedup | assay_signed_message_seconds | 0.0560 | 0.0529 | 0.0566 | 0.0554 | 0.0015 | 0.0548 | 0.0528 | 0.0616 | 0.0552 | 0.0027 |
| 256 | alg19-dedup | assay_ladder_cache_hits | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 256 | alg19-dedup | assay_condensed_candidate_ladders_examined | 517 | 517 | 517 | 517 | 0 | 517 | 517 | 517 | 517 | 0 |
| 256 | alg19-dedup | assay_parse_signature_full_calls | 6 | 6 | 6 | 6 | 0 | 6 | 6 | 6 | 6 | 0 |
| 256 | alg19-dedup | assay_parse_signature_condensed_calls | 1034 | 1034 | 1034 | 1034 | 0 | 1034 | 1034 | 1034 | 1034 | 0 |
| 512 | alg18 | sign_wall_seconds | 7.8502 | 7.8381 | 7.9439 | 7.8774 | 0.0579 | 7.8442 | 7.6655 | 7.9439 | 7.8340 | 0.0924 |
| 512 | alg18 | verify_wall_seconds | 12.4111 | 12.3761 | 12.5383 | 12.4418 | 0.0854 | 12.3936 | 12.2106 | 12.5383 | 12.3787 | 0.1334 |
| 512 | alg18 | zonemd_wall_seconds | 4.7053 | 4.6619 | 4.7338 | 4.7004 | 0.0362 | 4.6939 | 4.6619 | 4.7338 | 4.6929 | 0.0270 |
| 512 | alg18 | verify_peak_rss_kib | 34000 | 33964 | 34176 | 34047 | 113 | 33986 | 33964 | 34176 | 34013 | 81 |
| 512 | alg18 | mint_ml_dsa_sign_calls_total | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg18 | mint_openssl_sign_subprocess_launches | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg18 | assay_mldsa_verify_calls | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg18 | assay_mldsa_pkey_convert_calls | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg18 | assay_mldsa_pkeyutl_verify_calls | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg18 | assay_mldsa_verify_seconds | 10.9318 | 10.8852 | 11.0243 | 10.9471 | 0.0708 | 10.9085 | 10.7493 | 11.0243 | 10.8995 | 0.1124 |
| 512 | alg18 | assay_assay_parse_zone_seconds | 1.1181 | 1.1084 | 1.1396 | 1.1221 | 0.0160 | 1.1084 | 1.0905 | 1.1396 | 1.1122 | 0.0162 |
| 512 | alg18 | assay_signed_message_seconds | 0.1305 | 0.1277 | 0.1318 | 0.1300 | 0.0021 | 0.1285 | 0.1202 | 0.1318 | 0.1269 | 0.0047 |
| 512 | alg19-full | sign_wall_seconds | 4.9482 | 4.8251 | 4.9796 | 4.9176 | 0.0817 | 4.8867 | 4.8251 | 4.9796 | 4.8937 | 0.0619 |
| 512 | alg19-full | verify_wall_seconds | 23.8606 | 23.7654 | 24.1637 | 23.9299 | 0.2080 | 24.1005 | 23.7654 | 25.0531 | 24.2932 | 0.5419 |
| 512 | alg19-full | zonemd_wall_seconds | 5.3375 | 5.3176 | 5.4906 | 5.3819 | 0.0946 | 5.3478 | 5.3154 | 5.4906 | 5.3697 | 0.0668 |
| 512 | alg19-full | verify_peak_rss_kib | 34872 | 34836 | 35036 | 34915 | 107 | 34960 | 34836 | 35076 | 34959 | 106 |
| 512 | alg19-full | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-full | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-full | mint_cshake128_calls_total | 2059 | 2059 | 2059 | 2059 | 0 | 2059 | 2059 | 2059 | 2059 | 0 |
| 512 | alg19-full | mint_cshake128_seconds | 4.3307 | 4.2116 | 4.3572 | 4.2998 | 0.0776 | 4.2717 | 4.2116 | 4.3572 | 4.2773 | 0.0583 |
| 512 | alg19-full | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-full | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-full | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-full | assay_cshake128_calls_total | 11282 | 11282 | 11282 | 11282 | 0 | 11282 | 11282 | 11282 | 11282 | 0 |
| 512 | alg19-full | assay_keccak_f_calls | 22582 | 22582 | 22582 | 22582 | 0 | 22582 | 22582 | 22582 | 22582 | 0 |
| 512 | alg19-full | assay_cshake128_seconds | 22.1074 | 21.9906 | 22.4291 | 22.1757 | 0.2271 | 22.3714 | 21.9906 | 23.2794 | 22.5429 | 0.5396 |
| 512 | alg19-full | assay_proof_root_calls | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg19-full | assay_proof_root_seconds | 22.1508 | 22.0351 | 22.4755 | 22.2205 | 0.2283 | 22.4158 | 22.0351 | 23.3241 | 22.5871 | 0.5398 |
| 512 | alg19-full | assay_mtl_verify_calls | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg19-full | assay_mtl_verify_seconds | 22.2065 | 22.0982 | 22.5273 | 22.2773 | 0.2231 | 22.4657 | 22.0982 | 23.3741 | 22.6415 | 0.5379 |
| 512 | alg19-full | assay_parse_signed_ladder_calls | 2064 | 2064 | 2064 | 2064 | 0 | 2064 | 2064 | 2064 | 2064 | 0 |
| 512 | alg19-full | assay_parse_signed_ladder_seconds | 0.0462 | 0.0452 | 0.0484 | 0.0466 | 0.0016 | 0.0461 | 0.0452 | 0.0484 | 0.0462 | 0.0012 |
| 512 | alg19-full | assay_mldsa_verify_seconds | 0.0360 | 0.0356 | 0.0363 | 0.0360 | 0.0004 | 0.0361 | 0.0356 | 0.0363 | 0.0361 | 0.0003 |
| 512 | alg19-full | assay_assay_parse_zone_seconds | 1.2473 | 1.2447 | 1.2491 | 1.2470 | 0.0022 | 1.2482 | 1.2372 | 1.2834 | 1.2519 | 0.0161 |
| 512 | alg19-full | assay_signed_message_seconds | 0.1057 | 0.1041 | 0.1107 | 0.1068 | 0.0035 | 0.1048 | 0.1025 | 0.1107 | 0.1053 | 0.0029 |
| 512 | alg19-full | assay_ladder_cache_hits | 2061 | 2061 | 2061 | 2061 | 0 | 2061 | 2061 | 2061 | 2061 | 0 |
| 512 | alg19-full | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-full | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-full | assay_parse_signature_full_calls | 2064 | 2064 | 2064 | 2064 | 0 | 2064 | 2064 | 2064 | 2064 | 0 |
| 512 | alg19-dedup | sign_wall_seconds | 4.9213 | 4.8649 | 4.9557 | 4.9140 | 0.0458 | 4.9004 | 4.7829 | 4.9557 | 4.8876 | 0.0607 |
| 512 | alg19-dedup | verify_wall_seconds | 23.5546 | 23.0317 | 24.0678 | 23.5514 | 0.5180 | 23.3275 | 22.9619 | 24.0678 | 23.3785 | 0.4088 |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8633 | 0.8581 | 0.8782 | 0.8665 | 0.0104 | 0.8632 | 0.8581 | 0.8782 | 0.8647 | 0.0072 |
| 512 | alg19-dedup | verify_peak_rss_kib | 28780 | 28764 | 28836 | 28793 | 38 | 28776 | 28764 | 28952 | 28812 | 74 |
| 512 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | mint_cshake128_calls_total | 2059 | 2059 | 2059 | 2059 | 0 | 2059 | 2059 | 2059 | 2059 | 0 |
| 512 | alg19-dedup | mint_cshake128_seconds | 4.3494 | 4.2895 | 4.3594 | 4.3328 | 0.0378 | 4.3311 | 4.2220 | 4.3594 | 4.3138 | 0.0522 |
| 512 | alg19-dedup | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | assay_cshake128_calls_total | 11282 | 11282 | 11282 | 11282 | 0 | 11282 | 11282 | 11282 | 11282 | 0 |
| 512 | alg19-dedup | assay_keccak_f_calls | 22582 | 22582 | 22582 | 22582 | 0 | 22582 | 22582 | 22582 | 22582 | 0 |
| 512 | alg19-dedup | assay_cshake128_seconds | 22.7945 | 22.3034 | 23.3385 | 22.8121 | 0.5177 | 22.5992 | 22.2557 | 23.3385 | 22.6484 | 0.4002 |
| 512 | alg19-dedup | assay_proof_root_calls | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg19-dedup | assay_proof_root_seconds | 22.8393 | 22.3480 | 23.3824 | 22.8566 | 0.5174 | 22.6426 | 22.2985 | 23.3824 | 22.6923 | 0.4004 |
| 512 | alg19-dedup | assay_mtl_verify_calls | 1032 | 1032 | 1032 | 1032 | 0 | 1032 | 1032 | 1032 | 1032 | 0 |
| 512 | alg19-dedup | assay_mtl_verify_seconds | 22.8637 | 22.3717 | 23.4045 | 22.8800 | 0.5166 | 22.6656 | 22.3206 | 23.4045 | 22.7153 | 0.4004 |
| 512 | alg19-dedup | assay_parse_signed_ladder_calls | 6 | 6 | 6 | 6 | 0 | 6 | 6 | 6 | 6 | 0 |
| 512 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0003 | 0.0003 | 0.0003 | 0.0003 | 0.0000 | 0.0003 | 0.0002 | 0.0003 | 0.0002 | 0.0000 |
| 512 | alg19-dedup | assay_mldsa_verify_seconds | 0.0349 | 0.0348 | 0.0379 | 0.0359 | 0.0018 | 0.0354 | 0.0347 | 0.0390 | 0.0362 | 0.0018 |
| 512 | alg19-dedup | assay_assay_parse_zone_seconds | 0.2730 | 0.2725 | 0.2829 | 0.2761 | 0.0059 | 0.2750 | 0.2725 | 0.2829 | 0.2764 | 0.0041 |
| 512 | alg19-dedup | assay_signed_message_seconds | 0.1101 | 0.1084 | 0.1143 | 0.1109 | 0.0030 | 0.1092 | 0.1063 | 0.1143 | 0.1097 | 0.0031 |
| 512 | alg19-dedup | assay_ladder_cache_hits | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 0 |
| 512 | alg19-dedup | assay_condensed_candidate_ladders_examined | 1029 | 1029 | 1029 | 1029 | 0 | 1029 | 1029 | 1029 | 1029 | 0 |
| 512 | alg19-dedup | assay_parse_signature_full_calls | 6 | 6 | 6 | 6 | 0 | 6 | 6 | 6 | 6 | 0 |
| 512 | alg19-dedup | assay_parse_signature_condensed_calls | 2058 | 2058 | 2058 | 2058 | 0 | 2058 | 2058 | 2058 | 2058 | 0 |
