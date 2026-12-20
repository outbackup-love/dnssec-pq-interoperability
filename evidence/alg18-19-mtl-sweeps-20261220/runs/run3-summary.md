# Instrumented algorithm 18/19 MTL sweep

Toolkit: alg19-public-clone HEAD commit 2a4c617 (Release 0.3.25), instrumented copies only; generated 2026-12-20T10:56:45Z; Python 3.13.18; OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025).

Counts: 1, 16, 64, 256, 512; variants: alg18, alg19-full, alg19-dedup. Each count/variant ran one unrecorded warm-up then 5 recorded repeats (3 for 512). Variant order was shuffled per repeat with seeded random.Random; order seeds and orders are in `raw/order.json` and every raw record. Master seed 2026122003. at-time 20261220000000, draft 07 for algorithm 19, profile complete, dual ZONEMD SHA-384+SHA-512.

## Medians per count/variant

| Count | Variant | Runs | Sign s | Verify s | ZONEMD s | Peak RSS KiB | Zone bytes | RRSIG payload bytes | RRSIGs | Full/Cond | Unique ladders | Sign ops | Verify ops | Verify ok | ZONEMD ok |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|
| 1 | alg18 | 5 | 0.2000 | 0.2387 | 0.1134 | 26524 | 37634 | 24200 | 10 | 10/0 | 0 | 10 | 10 | True | True |
| 1 | alg19-full | 5 | 0.2041 | 0.2555 | 0.1198 | 26532 | 40106 | 26064 | 10 | 10/0 | 3 | 3 | 3 | True | True |
| 1 | alg19-dedup | 5 | 0.2040 | 0.2477 | 0.0895 | 26528 | 16866 | 8620 | 10 | 3/7 | 3 | 3 | 3 | True | True |
| 16 | alg18 | 5 | 0.4212 | 0.5964 | 0.2488 | 26672 | 139221 | 96800 | 40 | 40/0 | 0 | 40 | 40 | True | True |
| 16 | alg19-full | 5 | 0.3321 | 0.6570 | 0.2713 | 26708 | 153933 | 107872 | 40 | 40/0 | 3 | 3 | 3 | True | True |
| 16 | alg19-dedup | 5 | 0.3256 | 0.6121 | 0.1083 | 26692 | 27837 | 13300 | 40 | 3/37 | 3 | 3 | 3 | True | True |
| 64 | alg18 | 5 | 1.1240 | 1.7432 | 0.6769 | 27460 | 464325 | 329120 | 136 | 136/0 | 0 | 136 | 136 | True | True |
| 64 | alg19-full | 5 | 0.7798 | 2.4817 | 0.7636 | 27528 | 521917 | 372320 | 136 | 136/0 | 3 | 3 | 3 | True | True |
| 64 | alg19-dedup | 5 | 0.7609 | 2.3204 | 0.1743 | 26720 | 68653 | 32372 | 136 | 3/133 | 3 | 3 | 3 | True | True |
| 256 | alg18 | 5 | 4.0469 | 6.3602 | 2.3935 | 30168 | 1764894 | 1258400 | 520 | 520/0 | 0 | 520 | 520 | True | True |
| 256 | alg19-full | 5 | 2.4910 | 11.4293 | 2.7029 | 30652 | 2010902 | 1442400 | 520 | 520/0 | 3 | 3 | 3 | True | True |
| 256 | alg19-dedup | 5 | 2.4583 | 10.8171 | 0.4585 | 27488 | 248966 | 120948 | 520 | 3/517 | 3 | 3 | 3 | True | True |
| 512 | alg18 | 3 | 7.7061 | 12.5036 | 4.6618 | 34004 | 3498926 | 2497440 | 1032 | 1032/0 | 0 | 1032 | 1032 | True | True |
| 512 | alg19-full | 3 | 4.9502 | 24.0709 | 5.2912 | 34876 | 4009126 | 2880096 | 1032 | 1032/0 | 3 | 3 | 3 | True | True |
| 512 | alg19-dedup | 3 | 4.8178 | 23.2864 | 0.8713 | 28792 | 502294 | 249972 | 1032 | 3/1029 | 3 | 3 | 3 | True | True |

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
| alg18 | 6.3602 | 0.5771 | 0.0621 | 0.0000 | 5.5459 | 0.0000 | 6.1851 | 0.1751 |
| alg19-full | 11.4293 | 0.6251 | 0.0543 | 0.0244 | 0.0345 | 10.5097 | 11.2479 | 0.1814 |
| alg19-dedup | 10.8171 | 0.1378 | 0.0550 | 0.0002 | 0.0337 | 10.3799 | 10.6066 | 0.2106 |

Nested measured components and residuals (do not add subsets to the exclusive sum above):

| Variant | ML-DSA verify total (measured) | pkey DER→PEM (measured subset) | pkeyutl verify (measured subset) | ML-DSA file/temp residual | `proof_root` total (measured) | cSHAKE128 (measured subset) | proof arithmetic residual | `mtl_verify` total (measured, overlapping reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| alg18 | 5.5459 | 2.6939 | 2.5229 | 0.3290 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| alg19-full | 0.0345 | 0.0174 | 0.0152 | 0.0019 | 10.5097 | 10.4887 | 0.0210 | 10.5365 |
| alg19-dedup | 0.0337 | 0.0166 | 0.0147 | 0.0025 | 10.3799 | 10.3586 | 0.0213 | 10.3911 |

`mtl_verify` overlaps ladder parse, proof_root and any in-verify ML-DSA verify; at 256 algorithm 19 ML-DSA verification occurs in the preverify pass, so its time is outside `mtl_verify` and inside ML-DSA verify total.

## 256/512 measured counter/timer medians

| Count | Variant | Mint sign calls | OpenSSL sign launches | Mint cSHAKE | Mint cSHAKE s | Assay verify calls | pkey convert | pkeyutl verify | Assay cSHAKE | Assay keccak_f | Assay cSHAKE s | Ladder parse calls | Ladder parse s | Proof calls | Proof s | `mtl_verify` calls | `mtl_verify` s | Ladder hits/misses/retained | Candidates | Parse full/cond | Zone parse s | Canon s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|
| 256 | alg18 | 520 | 520 | 0 | 0.0000 | 520 | 520 | 520 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 0.5771 | 0.0621 |
| 256 | alg19-full | 3 | 3 | 1035 | 2.1006 | 3 | 3 | 3 | 5138 | 10294 | 10.4887 | 1040 | 0.0244 | 520 | 10.5097 | 520 | 10.5365 | 1037/3/3 | 0 | 1040/0 | 0.6251 | 0.0543 |
| 256 | alg19-dedup | 3 | 3 | 1035 | 2.0577 | 3 | 3 | 3 | 5138 | 10294 | 10.3586 | 6 | 0.0002 | 520 | 10.3799 | 520 | 10.3911 | 3/3/3 | 517 | 6/1034 | 0.1378 | 0.0550 |
| 512 | alg18 | 1032 | 1032 | 0 | 0.0000 | 1032 | 1032 | 1032 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 1.0968 | 0.1202 |
| 512 | alg19-full | 3 | 3 | 2059 | 4.3251 | 3 | 3 | 3 | 11282 | 22582 | 22.3215 | 2064 | 0.0477 | 1032 | 22.3666 | 1032 | 22.4236 | 2061/3/3 | 0 | 2064/0 | 1.2449 | 0.1084 |
| 512 | alg19-dedup | 3 | 3 | 2059 | 4.2528 | 3 | 3 | 3 | 11282 | 22582 | 22.5581 | 6 | 0.0002 | 1032 | 22.6022 | 1032 | 22.6247 | 3/3/3 | 1029 | 6/2058 | 0.2786 | 0.1084 |

## Derived statistics coverage

`summary.json` contains min/max/mean/stdev/median/n per count/variant for every basic metric, instrumented counter and timer. Key 256/512 wall-time statistics:

| Count | Variant | Metric | Median | Min | Max | Mean | Stdev |
|---:|---|---|---:|---:|---:|---:|---:|
| 256 | alg18 | sign_wall_seconds | 4.0469 | 3.9846 | 4.0599 | 4.0326 | 0.0301 |
| 256 | alg18 | verify_wall_seconds | 6.3602 | 6.2301 | 6.4402 | 6.3485 | 0.0753 |
| 256 | alg18 | zonemd_wall_seconds | 2.3935 | 2.3564 | 2.4112 | 2.3869 | 0.0232 |
| 256 | alg18 | verify_peak_rss_kib | 30168.0000 | 30132.0000 | 30208.0000 | 30164.8000 | 29.3121 |
| 256 | alg19-full | sign_wall_seconds | 2.4910 | 2.4332 | 2.5249 | 2.4865 | 0.0358 |
| 256 | alg19-full | verify_wall_seconds | 11.4293 | 11.2388 | 11.6362 | 11.4284 | 0.1420 |
| 256 | alg19-full | zonemd_wall_seconds | 2.7029 | 2.6774 | 2.7479 | 2.7071 | 0.0255 |
| 256 | alg19-full | verify_peak_rss_kib | 30652.0000 | 30516.0000 | 30744.0000 | 30639.2000 | 103.1271 |
| 256 | alg19-dedup | sign_wall_seconds | 2.4583 | 2.3679 | 2.4806 | 2.4373 | 0.0451 |
| 256 | alg19-dedup | verify_wall_seconds | 10.8171 | 10.5491 | 10.9492 | 10.7623 | 0.1744 |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4585 | 0.4578 | 0.4599 | 0.4589 | 0.0010 |
| 256 | alg19-dedup | verify_peak_rss_kib | 27488.0000 | 27388.0000 | 27684.0000 | 27537.6000 | 121.6750 |
| 512 | alg18 | sign_wall_seconds | 7.7061 | 7.6867 | 7.8016 | 7.7315 | 0.0615 |
| 512 | alg18 | verify_wall_seconds | 12.5036 | 12.3654 | 13.0853 | 12.6514 | 0.3820 |
| 512 | alg18 | zonemd_wall_seconds | 4.6618 | 4.6328 | 4.6665 | 4.6537 | 0.0183 |
| 512 | alg18 | verify_peak_rss_kib | 34004.0000 | 33976.0000 | 34196.0000 | 34058.6667 | 119.7553 |
| 512 | alg19-full | sign_wall_seconds | 4.9502 | 4.8316 | 4.9516 | 4.9111 | 0.0688 |
| 512 | alg19-full | verify_wall_seconds | 24.0709 | 24.0518 | 24.7357 | 24.2861 | 0.3894 |
| 512 | alg19-full | zonemd_wall_seconds | 5.2912 | 5.2464 | 5.4047 | 5.3141 | 0.0816 |
| 512 | alg19-full | verify_peak_rss_kib | 34876.0000 | 34740.0000 | 35044.0000 | 34886.6667 | 152.2804 |
| 512 | alg19-dedup | sign_wall_seconds | 4.8178 | 4.8160 | 4.8825 | 4.8388 | 0.0379 |
| 512 | alg19-dedup | verify_wall_seconds | 23.2864 | 22.9058 | 23.8252 | 23.3391 | 0.4620 |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8713 | 0.8651 | 0.8733 | 0.8699 | 0.0043 |
| 512 | alg19-dedup | verify_peak_rss_kib | 28792.0000 | 28780.0000 | 28796.0000 | 28789.3333 | 8.3267 |

## Notes

- All counters are instrumented inside the copied toolkit; raw counter JSON is embedded in each raw record.
- Timers use time.perf_counter; nested timers overlap and are marked measured subset or residual.
- Accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code.
- verify_peak_rss_kib is Assay peak RSS from /usr/bin/time -f %M, matching tools/measure-mtl.py.
