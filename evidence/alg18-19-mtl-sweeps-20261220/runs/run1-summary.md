# Instrumented algorithm 18/19 MTL sweep

Toolkit: alg19-public-clone HEAD commit 2a4c617 (Release 0.3.25), instrumented copies only; generated 2026-12-20T08:44:12Z; Python 3.13.18; OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025).

Counts: 1, 16, 64, 256, 512; variants: alg18, alg19-full, alg19-dedup. Each count/variant ran one unrecorded warm-up then 5 recorded repeats (3 for 512). Variant order was shuffled per repeat with seeded random.Random; order seeds and orders are in `raw/order.json` and every raw record. Master seed 20261220. at-time 20261220000000, draft 07 for algorithm 19, profile complete, dual ZONEMD SHA-384+SHA-512.

## Medians per count/variant

| Count | Variant | Runs | Sign s | Verify s | ZONEMD s | Peak RSS KiB | Zone bytes | RRSIG payload bytes | RRSIGs | Full/Cond | Unique ladders | Sign ops | Verify ops | Verify ok | ZONEMD ok |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|
| 1 | alg18 | 5 | 0.2069 | 0.2404 | 0.1176 | 26688 | 37634 | 24200 | 10 | 10/0 | 0 | 10 | 10 | True | True |
| 1 | alg19-full | 5 | 0.1994 | 0.2516 | 0.1191 | 26524 | 40106 | 26064 | 10 | 10/0 | 3 | 3 | 3 | True | True |
| 1 | alg19-dedup | 5 | 0.2039 | 0.2439 | 0.0891 | 26524 | 16866 | 8620 | 10 | 3/7 | 3 | 3 | 3 | True | True |
| 16 | alg18 | 5 | 0.4101 | 0.5896 | 0.2539 | 26716 | 139221 | 96800 | 40 | 40/0 | 0 | 40 | 40 | True | True |
| 16 | alg19-full | 5 | 0.3305 | 0.6489 | 0.2678 | 26808 | 153933 | 107872 | 40 | 40/0 | 3 | 3 | 3 | True | True |
| 16 | alg19-dedup | 5 | 0.3259 | 0.6057 | 0.1091 | 26680 | 27837 | 13300 | 40 | 3/37 | 3 | 3 | 3 | True | True |
| 64 | alg18 | 5 | 1.1321 | 1.7270 | 0.6764 | 27464 | 464325 | 329120 | 136 | 136/0 | 0 | 136 | 136 | True | True |
| 64 | alg19-full | 5 | 0.7611 | 2.4854 | 0.7562 | 27484 | 521917 | 372320 | 136 | 136/0 | 3 | 3 | 3 | True | True |
| 64 | alg19-dedup | 5 | 0.7514 | 2.3313 | 0.1738 | 26716 | 68653 | 32372 | 136 | 3/133 | 3 | 3 | 3 | True | True |
| 256 | alg18 | 5 | 4.0068 | 6.3689 | 2.4103 | 30328 | 1764894 | 1258400 | 520 | 520/0 | 0 | 520 | 520 | True | True |
| 256 | alg19-full | 5 | 2.4880 | 11.4699 | 2.7200 | 30564 | 2010902 | 1442400 | 520 | 520/0 | 3 | 3 | 3 | True | True |
| 256 | alg19-dedup | 5 | 2.4186 | 10.7815 | 0.4675 | 27676 | 248966 | 120948 | 520 | 3/517 | 3 | 3 | 3 | True | True |
| 512 | alg18 | 3 | 7.8293 | 12.2378 | 4.6828 | 33984 | 3498926 | 2497440 | 1032 | 1032/0 | 0 | 1032 | 1032 | True | True |
| 512 | alg19-full | 3 | 4.8686 | 24.8790 | 5.3580 | 35052 | 4009126 | 2880096 | 1032 | 1032/0 | 3 | 3 | 3 | True | True |
| 512 | alg19-dedup | 3 | 4.8799 | 23.2044 | 0.8632 | 28772 | 502294 | 249972 | 1032 | 3/1029 | 3 | 3 | 3 | True | True |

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
| alg18 | 6.3689 | 0.5598 | 0.0607 | 0.0000 | 5.5822 | 0.0000 | 6.2027 | 0.1662 |
| alg19-full | 11.4699 | 0.6535 | 0.0548 | 0.0241 | 0.0340 | 10.5537 | 11.3201 | 0.1498 |
| alg19-dedup | 10.7815 | 0.1372 | 0.0535 | 0.0002 | 0.0318 | 10.3821 | 10.6049 | 0.1766 |

Nested measured components and residuals (do not add subsets to the exclusive sum above):

| Variant | ML-DSA verify total (measured) | pkey DER→PEM (measured subset) | pkeyutl verify (measured subset) | ML-DSA file/temp residual | `proof_root` total (measured) | cSHAKE128 (measured subset) | proof arithmetic residual | `mtl_verify` total (measured, overlapping reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| alg18 | 5.5822 | 2.7024 | 2.5367 | 0.3431 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| alg19-full | 0.0340 | 0.0169 | 0.0148 | 0.0023 | 10.5537 | 10.5329 | 0.0208 | 10.5815 |
| alg19-dedup | 0.0318 | 0.0158 | 0.0142 | 0.0018 | 10.3821 | 10.3612 | 0.0209 | 10.3933 |

`mtl_verify` overlaps ladder parse, proof_root and any in-verify ML-DSA verify; at 256 algorithm 19 ML-DSA verification occurs in the preverify pass, so its time is outside `mtl_verify` and inside ML-DSA verify total.

## 256/512 measured counter/timer medians

| Count | Variant | Mint sign calls | OpenSSL sign launches | Mint cSHAKE | Mint cSHAKE s | Assay verify calls | pkey convert | pkeyutl verify | Assay cSHAKE | Assay keccak_f | Assay cSHAKE s | Ladder parse calls | Ladder parse s | Proof calls | Proof s | `mtl_verify` calls | `mtl_verify` s | Ladder hits/misses/retained | Candidates | Parse full/cond | Zone parse s | Canon s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|
| 256 | alg18 | 520 | 520 | 0 | 0.0000 | 520 | 520 | 520 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 0.5598 | 0.0607 |
| 256 | alg19-full | 3 | 3 | 1035 | 2.0887 | 3 | 3 | 3 | 5138 | 10294 | 10.5329 | 1040 | 0.0241 | 520 | 10.5537 | 520 | 10.5815 | 1037/3/3 | 0 | 1040/0 | 0.6535 | 0.0548 |
| 256 | alg19-dedup | 3 | 3 | 1035 | 2.0487 | 3 | 3 | 3 | 5138 | 10294 | 10.3612 | 6 | 0.0002 | 520 | 10.3821 | 520 | 10.3933 | 3/3/3 | 517 | 6/1034 | 0.1372 | 0.0535 |
| 512 | alg18 | 1032 | 1032 | 0 | 0.0000 | 1032 | 1032 | 1032 | 0 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0 | 0.0000 | 0/0/0 | 0 | 0/0 | 1.1077 | 0.1223 |
| 512 | alg19-full | 3 | 3 | 2059 | 4.2614 | 3 | 3 | 3 | 11282 | 22582 | 23.1374 | 2064 | 0.0459 | 1032 | 23.1810 | 1032 | 23.2385 | 2061/3/3 | 0 | 2064/0 | 1.2495 | 0.1035 |
| 512 | alg19-dedup | 3 | 3 | 2059 | 4.3129 | 3 | 3 | 3 | 11282 | 22582 | 22.4867 | 6 | 0.0002 | 1032 | 22.5301 | 1032 | 22.5521 | 3/3/3 | 1029 | 6/2058 | 0.2753 | 0.1070 |

## Derived statistics coverage

`summary.json` contains min/max/mean/stdev/median/n per count/variant for every basic metric, instrumented counter and timer. Key 256/512 wall-time statistics:

| Count | Variant | Metric | Median | Min | Max | Mean | Stdev |
|---:|---|---|---:|---:|---:|---:|---:|
| 256 | alg18 | sign_wall_seconds | 4.0068 | 3.8394 | 4.3660 | 4.0353 | 0.1991 |
| 256 | alg18 | verify_wall_seconds | 6.3689 | 6.1616 | 6.8777 | 6.4231 | 0.2702 |
| 256 | alg18 | zonemd_wall_seconds | 2.4103 | 2.3888 | 2.4131 | 2.4052 | 0.0104 |
| 256 | alg18 | verify_peak_rss_kib | 30328.0000 | 30312.0000 | 30328.0000 | 30324.8000 | 7.1554 |
| 256 | alg19-full | sign_wall_seconds | 2.4880 | 2.4696 | 2.4965 | 2.4843 | 0.0132 |
| 256 | alg19-full | verify_wall_seconds | 11.4699 | 11.4312 | 11.6857 | 11.5026 | 0.1046 |
| 256 | alg19-full | zonemd_wall_seconds | 2.7200 | 2.6777 | 2.7372 | 2.7150 | 0.0229 |
| 256 | alg19-full | verify_peak_rss_kib | 30564.0000 | 30520.0000 | 30760.0000 | 30628.8000 | 117.2143 |
| 256 | alg19-dedup | sign_wall_seconds | 2.4186 | 2.3773 | 2.4519 | 2.4139 | 0.0272 |
| 256 | alg19-dedup | verify_wall_seconds | 10.7815 | 10.4678 | 11.0838 | 10.7889 | 0.2370 |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4675 | 0.4585 | 0.4743 | 0.4672 | 0.0066 |
| 256 | alg19-dedup | verify_peak_rss_kib | 27676.0000 | 27492.0000 | 27772.0000 | 27660.0000 | 102.2937 |
| 512 | alg18 | sign_wall_seconds | 7.8293 | 7.6655 | 7.8773 | 7.7907 | 0.1111 |
| 512 | alg18 | verify_wall_seconds | 12.2378 | 12.2106 | 12.4981 | 12.3155 | 0.1587 |
| 512 | alg18 | zonemd_wall_seconds | 4.6828 | 4.6686 | 4.7050 | 4.6855 | 0.0184 |
| 512 | alg18 | verify_peak_rss_kib | 33984.0000 | 33968.0000 | 33988.0000 | 33980.0000 | 10.5830 |
| 512 | alg19-full | sign_wall_seconds | 4.8686 | 4.8358 | 4.9047 | 4.8697 | 0.0345 |
| 512 | alg19-full | verify_wall_seconds | 24.8790 | 24.0373 | 25.0531 | 24.6564 | 0.5432 |
| 512 | alg19-full | zonemd_wall_seconds | 5.3580 | 5.3154 | 5.3991 | 5.3575 | 0.0418 |
| 512 | alg19-full | verify_peak_rss_kib | 35052.0000 | 34884.0000 | 35076.0000 | 35004.0000 | 104.6136 |
| 512 | alg19-dedup | sign_wall_seconds | 4.8799 | 4.7829 | 4.9210 | 4.8612 | 0.0709 |
| 512 | alg19-dedup | verify_wall_seconds | 23.2044 | 22.9619 | 23.4506 | 23.2056 | 0.2443 |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8632 | 0.8593 | 0.8663 | 0.8629 | 0.0035 |
| 512 | alg19-dedup | verify_peak_rss_kib | 28772.0000 | 28768.0000 | 28952.0000 | 28830.6667 | 105.0968 |

## Notes

- All counters are instrumented inside the copied toolkit; raw counter JSON is embedded in each raw record.
- Timers use time.perf_counter; nested timers overlap and are marked measured subset or residual.
- Accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code.
- verify_peak_rss_kib is Assay peak RSS from /usr/bin/time -f %M, matching tools/measure-mtl.py.
