# Instrumented algorithm 18/19 MTL sweep

Toolkit: alg19-public-clone HEAD commit 2a4c617 (Release 0.3.25), instrumented copies only; generated 2026-12-20T11:08:36Z; Python 3.13.18; OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025).

Counts: 1, 16, 64, 256, 512; variants: alg18, alg19-full, alg19-dedup. Each count/variant ran one unrecorded warm-up then 5 recorded repeats (3 for 512). Variant order was shuffled per repeat with seeded random.Random; order seeds and orders are in `raw/order.json` and every raw record. Master seed 2026122004. at-time 20261220000000, draft 07 for algorithm 19, profile complete, dual ZONEMD SHA-384+SHA-512.

## Medians per count/variant

| Count | Variant | Runs | Sign s | Verify s | ZONEMD s | Peak RSS KiB | Zone bytes | RRSIG payload bytes | RRSIGs | Full/Cond | Unique ladders | Sign ops | Verify ops | Verify ok | ZONEMD ok |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|
| 1 | alg18 | 5 | 0.1930 | 0.2356 | 0.1155 | 26696 | 37634 | 24200 | 10 | 10/0 | 0 | 10 | 10 | True | True |
| 1 | alg19-full | 5 | 0.1998 | 0.2506 | 0.1196 | 26528 | 40106 | 26064 | 10 | 10/0 | 3 | 3 | 3 | True | True |
| 1 | alg19-dedup | 5 | 0.1981 | 0.2435 | 0.0897 | 26512 | 16866 | 8620 | 10 | 3/7 | 3 | 3 | 3 | True | True |
| 16 | alg18 | 5 | 0.4088 | 0.5886 | 0.2501 | 26700 | 139221 | 96800 | 40 | 40/0 | 0 | 40 | 40 | True | True |
| 16 | alg19-full | 5 | 0.3311 | 0.6545 | 0.2695 | 26716 | 153933 | 107872 | 40 | 40/0 | 3 | 3 | 3 | True | True |
| 16 | alg19-dedup | 5 | 0.3240 | 0.6124 | 0.1076 | 26516 | 27837 | 13300 | 40 | 3/37 | 3 | 3 | 3 | True | True |
| 64 | alg18 | 5 | 1.1088 | 1.7399 | 0.6787 | 27428 | 464325 | 329120 | 136 | 136/0 | 0 | 136 | 136 | True | True |
| 64 | alg19-full | 5 | 0.7591 | 2.4478 | 0.7574 | 27524 | 521917 | 372320 | 136 | 136/0 | 3 | 3 | 3 | True | True |
| 64 | alg19-dedup | 5 | 0.7412 | 2.3080 | 0.1759 | 26684 | 68653 | 32372 | 136 | 3/133 | 3 | 3 | 3 | True | True |
| 256 | alg18 | 5 | 3.9747 | 6.1810 | 2.3857 | 30136 | 1764894 | 1258400 | 520 | 520/0 | 0 | 520 | 520 | True | True |
| 256 | alg19-full | 5 | 2.4792 | 11.1726 | 2.7074 | 30624 | 2010902 | 1442400 | 520 | 520/0 | 3 | 3 | 3 | True | True |
| 256 | alg19-dedup | 5 | 2.4301 | 10.6076 | 0.4577 | 27668 | 248966 | 120948 | 520 | 3/517 | 3 | 3 | 3 | True | True |
| 512 | alg18 | 3 | 7.7724 | 12.2850 | 4.6627 | 34000 | 3498926 | 2497440 | 1032 | 1032/0 | 0 | 1032 | 1032 | True | True |
| 512 | alg19-full | 3 | 4.9431 | 24.5106 | 5.3096 | 34984 | 4009126 | 2880096 | 1032 | 1032/0 | 3 | 3 | 3 | True | True |
| 512 | alg19-dedup | 3 | 4.9609 | 23.0853 | 0.8492 | 28736 | 502294 | 249972 | 1032 | 3/1029 | 3 | 3 | 3 | True | True |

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
| alg18 | 6.1810 | 0.5575 | 0.0585 | 0.0000 | 5.4027 | 0.0000 | 6.0187 | 0.1623 |
| alg19-full | 11.1726 | 0.6235 | 0.0530 | 0.0233 | 0.0332 | 10.2554 | 10.9886 | 0.1840 |
| alg19-dedup | 10.6076 | 0.1360 | 0.0533 | 0.0002 | 0.0324 | 10.2111 | 10.4330 | 0.1746 |

Nested measured components and residuals (do not add subsets to the exclusive sum above):

| Variant | ML-DSA verify total (measured) | pkey DER→PEM (measured subset) | pkeyutl verify (measured subset) | ML-DSA file/temp residual | `proof_root` total (measured) | cSHAKE128 (measured subset) | proof arithmetic residual | `mtl_verify` total (measured, overlapping reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| alg18 | 5.4027 | 2.6669 | 2.4684 | 0.2674 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| alg19-full | 0.0332 | 0.0163 | 0.0150 | 0.0019 | 10.2554 | 10.2351 | 0.0203 | 10.2814 |
| alg19-dedup | 0.0324 | 0.0162 | 0.0143 | 0.0020 | 10.2111 | 10.1914 | 0.0197 | 10.2220 |

`mtl_verify` overlaps ladder parse, proof_root and any in-verify ML-DSA verify; at 256 algorithm 19 ML-DSA verification occurs in the preverify pass, so its time is outside `mtl_verify` and inside ML-DSA verify total.

## 256/512 measured counter/timer medians

| Count | Variant | Mint sign calls | OpenSSL sign launches | Mint cSHAKE | Mint cSHAKE s | Assay verify calls | pkey convert | pkeyutl verify | Assay cSHAKE | Assay keccak_f | Assay cSHAKE s | Ladder parse calls | Ladder parse s | Proof calls | Proof s | `mtl_verify` calls | `mtl_verify` s | Ladder hits/misses/retained | Candidates | Parse full/cond | Zone parse s | Canon s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|
| 256 | alg18 | 520 | 520 | 0 | 0.0000 | 520 | 520 | 520 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 0.5575 | 0.0585 |
| 256 | alg19-full | 3 | 3 | 1035 | 2.0898 | 3 | 3 | 3 | 5138 | 10294 | 10.2351 | 1040 | 0.0233 | 520 | 10.2554 | 520 | 10.2814 | 1037/3/3 | 0 | 1040/0 | 0.6235 | 0.0530 |
| 256 | alg19-dedup | 3 | 3 | 1035 | 2.0621 | 3 | 3 | 3 | 5138 | 10294 | 10.1914 | 6 | 0.0002 | 520 | 10.2111 | 520 | 10.2220 | 3/3/3 | 517 | 6/1034 | 0.1360 | 0.0533 |
| 512 | alg18 | 1032 | 1032 | 0 | 0.0000 | 1032 | 1032 | 1032 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 1.0938 | 0.1182 |
| 512 | alg19-full | 3 | 3 | 2059 | 4.3243 | 3 | 3 | 3 | 11282 | 22582 | 22.7583 | 2064 | 0.0473 | 1032 | 22.8052 | 1032 | 22.8661 | 2061/3/3 | 0 | 2064/0 | 1.2503 | 0.1096 |
| 512 | alg19-dedup | 3 | 3 | 2059 | 4.2948 | 3 | 3 | 3 | 11282 | 22582 | 22.3560 | 6 | 0.0003 | 1032 | 22.4011 | 1032 | 22.4244 | 3/3/3 | 1029 | 6/2058 | 0.2692 | 0.1084 |

## Derived statistics coverage

`summary.json` contains min/max/mean/stdev/median/n per count/variant for every basic metric, instrumented counter and timer. Key 256/512 wall-time statistics:

| Count | Variant | Metric | Median | Min | Max | Mean | Stdev |
|---:|---|---|---:|---:|---:|---:|---:|
| 256 | alg18 | sign_wall_seconds | 3.9747 | 3.9296 | 4.0003 | 3.9709 | 0.0257 |
| 256 | alg18 | verify_wall_seconds | 6.1810 | 6.1760 | 6.2686 | 6.2058 | 0.0404 |
| 256 | alg18 | zonemd_wall_seconds | 2.3857 | 2.3687 | 2.4192 | 2.3876 | 0.0193 |
| 256 | alg18 | verify_peak_rss_kib | 30136.0000 | 30036.0000 | 30296.0000 | 30156.0000 | 94.2762 |
| 256 | alg19-full | sign_wall_seconds | 2.4792 | 2.4057 | 2.4910 | 2.4590 | 0.0359 |
| 256 | alg19-full | verify_wall_seconds | 11.1726 | 11.1441 | 11.3054 | 11.2179 | 0.0772 |
| 256 | alg19-full | zonemd_wall_seconds | 2.7074 | 2.6872 | 2.7325 | 2.7115 | 0.0203 |
| 256 | alg19-full | verify_peak_rss_kib | 30624.0000 | 30536.0000 | 30756.0000 | 30642.4000 | 101.9255 |
| 256 | alg19-dedup | sign_wall_seconds | 2.4301 | 2.4219 | 2.4815 | 2.4455 | 0.0265 |
| 256 | alg19-dedup | verify_wall_seconds | 10.6076 | 10.4841 | 10.6530 | 10.5891 | 0.0689 |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4577 | 0.4563 | 0.4630 | 0.4593 | 0.0034 |
| 256 | alg19-dedup | verify_peak_rss_kib | 27668.0000 | 27464.0000 | 27680.0000 | 27630.4000 | 93.2352 |
| 512 | alg18 | sign_wall_seconds | 7.7724 | 7.6534 | 7.9901 | 7.8053 | 0.1708 |
| 512 | alg18 | verify_wall_seconds | 12.2850 | 12.2753 | 12.3166 | 12.2923 | 0.0216 |
| 512 | alg18 | zonemd_wall_seconds | 4.6627 | 4.6445 | 4.7376 | 4.6816 | 0.0494 |
| 512 | alg18 | verify_peak_rss_kib | 34000.0000 | 33996.0000 | 34056.0000 | 34017.3333 | 33.5460 |
| 512 | alg19-full | sign_wall_seconds | 4.9431 | 4.9274 | 5.0090 | 4.9599 | 0.0433 |
| 512 | alg19-full | verify_wall_seconds | 24.5106 | 24.0826 | 24.5401 | 24.3778 | 0.2561 |
| 512 | alg19-full | zonemd_wall_seconds | 5.3096 | 5.2935 | 5.4015 | 5.3349 | 0.0582 |
| 512 | alg19-full | verify_peak_rss_kib | 34984.0000 | 34764.0000 | 35068.0000 | 34938.6667 | 156.9883 |
| 512 | alg19-dedup | sign_wall_seconds | 4.9609 | 4.8388 | 4.9656 | 4.9217 | 0.0719 |
| 512 | alg19-dedup | verify_wall_seconds | 23.0853 | 23.0296 | 23.1592 | 23.0913 | 0.0650 |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8492 | 0.8486 | 0.8617 | 0.8532 | 0.0074 |
| 512 | alg19-dedup | verify_peak_rss_kib | 28736.0000 | 28664.0000 | 28796.0000 | 28732.0000 | 66.0908 |

## Notes

- All counters are instrumented inside the copied toolkit; raw counter JSON is embedded in each raw record.
- Timers use time.perf_counter; nested timers overlap and are marked measured subset or residual.
- Accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code.
- verify_peak_rss_kib is Assay peak RSS from /usr/bin/time -f %M, matching tools/measure-mtl.py.
