# Dedup Designs instrumented sweeps: combined five-run statistics

Generated 2026-12-20T11:32:16Z. Pools recorded repeats from all five sweeps read-only: `instrumented/` (run1), `instrumented-run2/`, `instrumented-run3/`, `instrumented-run4/`, `instrumented-run5/`. Counts 1, 16, 64, 256, 512; variants alg18, alg19-full, alg19-dedup; one unrecorded warm-up per count/variant; 5 recorded repeats per sweep for counts <=256 and 3 for 512. Combined n = 25 for 1/16/64/256 and 15 for 512.

## Checks across all five sweeps

- All sign_ok / verify_ok / zonemd_ok: **PASS**
- All counter invariants (independent evaluation across 7280 checks, 0 mismatches): **PASS**
- Counters identical across repeats within every run: **PASS**
- Counters agree across all five runs for every count/variant: **PASS**
- All five per-run summary invariant sets pass: **PASS**

| Sweep | Source dir | Master seed | Records | sign/verify/zonemd ok | Invariants ok | Independent mismatches |
|---|---|---:|---:|---|---|---:|
| run1 | `<workdir>/instrumented` | 20261220 | 69 | True/True/True | True | 0 |
| run2 | `<workdir>/instrumented-run2` | 2026122002 | 69 | True/True/True | True | 0 |
| run3 | `<workdir>/instrumented-run3` | 2026122003 | 69 | True/True/True | True | 0 |
| run4 | `<workdir>/instrumented-run4` | 2026122004 | 69 | True/True/True | True | 0 |
| run5 | `<workdir>/instrumented-run5` | 2026122005 | 69 | True/True/True | True | 0 |

Per-count/variant counter equality across the five sweeps: **ALL AGREE** (raw counter dictionaries are identical across every recorded repeat in every run).

## Combined 256 and 512 medians and ranges

Columns: median | min | max | mean | stdev | n.

| Count | Variant | Metric | Median | Min | Max | Mean | Stdev | n |
|---:|---|---|---:|---:|---:|---:|---:|---:|
| 256 | alg18 | sign_wall_seconds | 4.0003 | 3.8394 | 4.3660 | 4.0046 | 0.0978 | 25 |
| 256 | alg18 | verify_wall_seconds | 6.2938 | 6.1263 | 6.8777 | 6.3191 | 0.1660 | 25 |
| 256 | alg18 | zonemd_wall_seconds | 2.3885 | 2.3418 | 2.4192 | 2.3867 | 0.0202 | 25 |
| 256 | alg18 | verify_peak_rss_kib | 30180 | 30036 | 30328 | 30216 | 96 | 25 |
| 256 | alg18 | signed_zone_bytes | 1764894 | 1764894 | 1764894 | 1764894 | 0 | 25 |
| 256 | alg18 | total_rrsig_payload_bytes | 1258400 | 1258400 | 1258400 | 1258400 | 0 | 25 |
| 256 | alg18 | rrsig_count | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg18 | full_rrsig_count | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg18 | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 25 |
| 256 | alg18 | unique_signed_ladders | 0 | 0 | 0 | 0 | 0 | 25 |
| 256 | alg18 | ml_dsa_sign_ops_model | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg18 | verify_ml_dsa_ops_model | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg18 | mint_ml_dsa_sign_calls_total | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg18 | mint_openssl_sign_subprocess_launches | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg18 | assay_mldsa_verify_calls | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg18 | assay_mldsa_verify_seconds | 5.4813 | 5.3467 | 6.0710 | 5.5139 | 0.1529 | 25 |
| 256 | alg18 | assay_assay_parse_zone_seconds | 0.5607 | 0.5487 | 0.5975 | 0.5631 | 0.0125 | 25 |
| 256 | alg18 | assay_signed_message_seconds | 0.0599 | 0.0572 | 0.0780 | 0.0619 | 0.0049 | 25 |
| 256 | alg19-full | sign_wall_seconds | 2.4709 | 2.4057 | 2.5249 | 2.4643 | 0.0323 | 25 |
| 256 | alg19-full | verify_wall_seconds | 11.3312 | 11.0037 | 11.6857 | 11.3490 | 0.1635 | 25 |
| 256 | alg19-full | zonemd_wall_seconds | 2.7074 | 2.6774 | 2.8251 | 2.7200 | 0.0386 | 25 |
| 256 | alg19-full | verify_peak_rss_kib | 30624 | 30516 | 30932 | 30645 | 112 | 25 |
| 256 | alg19-full | signed_zone_bytes | 2010902 | 2010902 | 2010902 | 2010902 | 0 | 25 |
| 256 | alg19-full | total_rrsig_payload_bytes | 1442400 | 1442400 | 1442400 | 1442400 | 0 | 25 |
| 256 | alg19-full | rrsig_count | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg19-full | full_rrsig_count | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg19-full | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 25 |
| 256 | alg19-full | unique_signed_ladders | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-full | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-full | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-full | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-full | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-full | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-full | assay_cshake128_calls_total | 5138 | 5138 | 5138 | 5138 | 0 | 25 |
| 256 | alg19-full | assay_proof_root_calls | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg19-full | assay_proof_root_seconds | 10.4174 | 10.0845 | 10.7285 | 10.4222 | 0.1580 | 25 |
| 256 | alg19-full | assay_mtl_verify_calls | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg19-full | assay_mtl_verify_seconds | 10.4428 | 10.1107 | 10.7554 | 10.4493 | 0.1581 | 25 |
| 256 | alg19-full | assay_parse_signed_ladder_calls | 1040 | 1040 | 1040 | 1040 | 0 | 25 |
| 256 | alg19-full | assay_parse_signed_ladder_seconds | 0.0239 | 0.0228 | 0.0249 | 0.0238 | 0.0006 | 25 |
| 256 | alg19-full | assay_mldsa_verify_seconds | 0.0336 | 0.0308 | 0.0358 | 0.0335 | 0.0012 | 25 |
| 256 | alg19-full | assay_assay_parse_zone_seconds | 0.6273 | 0.6172 | 0.6650 | 0.6313 | 0.0129 | 25 |
| 256 | alg19-full | assay_signed_message_seconds | 0.0543 | 0.0515 | 0.0568 | 0.0542 | 0.0014 | 25 |
| 256 | alg19-dedup | sign_wall_seconds | 2.4359 | 2.3679 | 2.5737 | 2.4429 | 0.0426 | 25 |
| 256 | alg19-dedup | verify_wall_seconds | 10.6633 | 10.4678 | 11.0838 | 10.7011 | 0.1648 | 25 |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4599 | 0.4510 | 0.4960 | 0.4632 | 0.0097 | 25 |
| 256 | alg19-dedup | verify_peak_rss_kib | 27668 | 27388 | 27772 | 27616 | 106 | 25 |
| 256 | alg19-dedup | signed_zone_bytes | 248966 | 248966 | 248966 | 248966 | 0 | 25 |
| 256 | alg19-dedup | total_rrsig_payload_bytes | 120948 | 120948 | 120948 | 120948 | 0 | 25 |
| 256 | alg19-dedup | rrsig_count | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg19-dedup | full_rrsig_count | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-dedup | condensed_rrsig_count | 517 | 517 | 517 | 517 | 0 | 25 |
| 256 | alg19-dedup | unique_signed_ladders | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-dedup | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-dedup | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-dedup | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 25 |
| 256 | alg19-dedup | assay_cshake128_calls_total | 5138 | 5138 | 5138 | 5138 | 0 | 25 |
| 256 | alg19-dedup | assay_proof_root_calls | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg19-dedup | assay_proof_root_seconds | 10.2659 | 10.0724 | 10.6886 | 10.2939 | 0.1613 | 25 |
| 256 | alg19-dedup | assay_mtl_verify_calls | 520 | 520 | 520 | 520 | 0 | 25 |
| 256 | alg19-dedup | assay_mtl_verify_seconds | 10.2775 | 10.0836 | 10.6995 | 10.3052 | 0.1615 | 25 |
| 256 | alg19-dedup | assay_parse_signed_ladder_calls | 6 | 6 | 6 | 6 | 0 | 25 |
| 256 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0002 | 0.0002 | 0.0003 | 0.0002 | 0.0000 | 25 |
| 256 | alg19-dedup | assay_mldsa_verify_seconds | 0.0326 | 0.0307 | 0.0708 | 0.0343 | 0.0077 | 25 |
| 256 | alg19-dedup | assay_assay_parse_zone_seconds | 0.1371 | 0.1339 | 0.1482 | 0.1375 | 0.0028 | 25 |
| 256 | alg19-dedup | assay_signed_message_seconds | 0.0535 | 0.0519 | 0.0616 | 0.0543 | 0.0021 | 25 |
| 512 | alg18 | sign_wall_seconds | 7.8293 | 7.5730 | 7.9901 | 7.7997 | 0.1214 | 15 |
| 512 | alg18 | verify_wall_seconds | 12.3654 | 12.2106 | 13.0853 | 12.4315 | 0.2168 | 15 |
| 512 | alg18 | zonemd_wall_seconds | 4.6828 | 4.6328 | 4.7714 | 4.6912 | 0.0400 | 15 |
| 512 | alg18 | verify_peak_rss_kib | 33996 | 33816 | 34196 | 34006 | 89 | 15 |
| 512 | alg18 | signed_zone_bytes | 3498926 | 3498926 | 3498926 | 3498926 | 0 | 15 |
| 512 | alg18 | total_rrsig_payload_bytes | 2497440 | 2497440 | 2497440 | 2497440 | 0 | 15 |
| 512 | alg18 | rrsig_count | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg18 | full_rrsig_count | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg18 | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 15 |
| 512 | alg18 | unique_signed_ladders | 0 | 0 | 0 | 0 | 0 | 15 |
| 512 | alg18 | ml_dsa_sign_ops_model | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg18 | verify_ml_dsa_ops_model | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg18 | mint_ml_dsa_sign_calls_total | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg18 | mint_openssl_sign_subprocess_launches | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg18 | assay_mldsa_verify_calls | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg18 | assay_mldsa_verify_seconds | 10.9086 | 10.7493 | 11.6350 | 10.9635 | 0.2105 | 15 |
| 512 | alg18 | assay_assay_parse_zone_seconds | 1.1012 | 1.0875 | 1.1396 | 1.1046 | 0.0153 | 15 |
| 512 | alg18 | assay_signed_message_seconds | 0.1223 | 0.1176 | 0.1407 | 0.1249 | 0.0065 | 15 |
| 512 | alg19-full | sign_wall_seconds | 4.9342 | 4.8251 | 5.0230 | 4.9187 | 0.0640 | 15 |
| 512 | alg19-full | verify_wall_seconds | 24.2850 | 23.7654 | 25.0531 | 24.3248 | 0.3728 | 15 |
| 512 | alg19-full | zonemd_wall_seconds | 5.3375 | 5.2464 | 5.6744 | 5.3682 | 0.1035 | 15 |
| 512 | alg19-full | verify_peak_rss_kib | 34884 | 34740 | 35076 | 34937 | 116 | 15 |
| 512 | alg19-full | signed_zone_bytes | 4009126 | 4009126 | 4009126 | 4009126 | 0 | 15 |
| 512 | alg19-full | total_rrsig_payload_bytes | 2880096 | 2880096 | 2880096 | 2880096 | 0 | 15 |
| 512 | alg19-full | rrsig_count | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg19-full | full_rrsig_count | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg19-full | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 15 |
| 512 | alg19-full | unique_signed_ladders | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-full | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-full | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-full | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-full | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-full | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-full | assay_cshake128_calls_total | 11282 | 11282 | 11282 | 11282 | 0 | 15 |
| 512 | alg19-full | assay_proof_root_calls | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg19-full | assay_proof_root_seconds | 22.5645 | 22.0351 | 23.3241 | 22.6108 | 0.3703 | 15 |
| 512 | alg19-full | assay_mtl_verify_calls | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg19-full | assay_mtl_verify_seconds | 22.6296 | 22.0982 | 23.3741 | 22.6676 | 0.3694 | 15 |
| 512 | alg19-full | assay_parse_signed_ladder_calls | 2064 | 2064 | 2064 | 2064 | 0 | 15 |
| 512 | alg19-full | assay_parse_signed_ladder_seconds | 0.0472 | 0.0452 | 0.0494 | 0.0470 | 0.0013 | 15 |
| 512 | alg19-full | assay_mldsa_verify_seconds | 0.0360 | 0.0349 | 0.0364 | 0.0359 | 0.0004 | 15 |
| 512 | alg19-full | assay_assay_parse_zone_seconds | 1.2491 | 1.2308 | 1.2834 | 1.2497 | 0.0140 | 15 |
| 512 | alg19-full | assay_signed_message_seconds | 0.1057 | 0.1025 | 0.1120 | 0.1071 | 0.0031 | 15 |
| 512 | alg19-dedup | sign_wall_seconds | 4.8825 | 4.7829 | 5.0033 | 4.8937 | 0.0690 | 15 |
| 512 | alg19-dedup | verify_wall_seconds | 23.1592 | 22.8110 | 24.0678 | 23.2585 | 0.3475 | 15 |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8617 | 0.8486 | 0.8782 | 0.8622 | 0.0081 | 15 |
| 512 | alg19-dedup | verify_peak_rss_kib | 28780 | 28600 | 28960 | 28792 | 93 | 15 |
| 512 | alg19-dedup | signed_zone_bytes | 502294 | 502294 | 502294 | 502294 | 0 | 15 |
| 512 | alg19-dedup | total_rrsig_payload_bytes | 249972 | 249972 | 249972 | 249972 | 0 | 15 |
| 512 | alg19-dedup | rrsig_count | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg19-dedup | full_rrsig_count | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-dedup | condensed_rrsig_count | 1029 | 1029 | 1029 | 1029 | 0 | 15 |
| 512 | alg19-dedup | unique_signed_ladders | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-dedup | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-dedup | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-dedup | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 0 | 15 |
| 512 | alg19-dedup | assay_cshake128_calls_total | 11282 | 11282 | 11282 | 11282 | 0 | 15 |
| 512 | alg19-dedup | assay_proof_root_calls | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg19-dedup | assay_proof_root_seconds | 22.4911 | 22.1496 | 23.3824 | 22.5754 | 0.3393 | 15 |
| 512 | alg19-dedup | assay_mtl_verify_calls | 1032 | 1032 | 1032 | 1032 | 0 | 15 |
| 512 | alg19-dedup | assay_mtl_verify_seconds | 22.5136 | 22.1714 | 23.4045 | 22.5984 | 0.3393 | 15 |
| 512 | alg19-dedup | assay_parse_signed_ladder_calls | 6 | 6 | 6 | 6 | 0 | 15 |
| 512 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0003 | 0.0002 | 0.0003 | 0.0002 | 0.0000 | 15 |
| 512 | alg19-dedup | assay_mldsa_verify_seconds | 0.0359 | 0.0347 | 0.0390 | 0.0361 | 0.0013 | 15 |
| 512 | alg19-dedup | assay_assay_parse_zone_seconds | 0.2747 | 0.2687 | 0.2909 | 0.2758 | 0.0058 | 15 |
| 512 | alg19-dedup | assay_signed_message_seconds | 0.1084 | 0.1036 | 0.1143 | 0.1091 | 0.0028 | 15 |

## Combined all-count wall/RSS summary

| Count | Variant | n | Sign median (range) s | Verify median (range) s | ZONEMD median (range) s | Peak RSS median (range) KiB |
|---:|---|---:|---|---|---|---|
| 1 | alg18 | 25 | 0.1951 (0.1869-0.2247) | 0.2362 (0.2281-0.6918) | 0.1144 (0.1119-0.1223) | 26520 (26432-26776) |
| 1 | alg19-full | 25 | 0.1998 (0.1927-0.2141) | 0.2516 (0.2407-0.2887) | 0.1192 (0.1154-0.5362) | 26532 (26396-26724) |
| 1 | alg19-dedup | 25 | 0.2012 (0.1924-0.2707) | 0.2437 (0.2383-0.3200) | 0.0891 (0.0850-0.0947) | 26524 (26472-26532) |
| 16 | alg18 | 25 | 0.4165 (0.4010-0.4762) | 0.5907 (0.5761-0.6429) | 0.2488 (0.2435-0.2582) | 26696 (26488-26900) |
| 16 | alg19-full | 25 | 0.3311 (0.3237-0.3738) | 0.6528 (0.6305-0.6664) | 0.2697 (0.2631-0.3064) | 26720 (26624-26948) |
| 16 | alg19-dedup | 25 | 0.3253 (0.3177-0.3783) | 0.6121 (0.5905-0.6685) | 0.1083 (0.1046-0.1440) | 26524 (26300-26744) |
| 64 | alg18 | 25 | 1.1240 (1.0842-1.1752) | 1.7284 (1.6856-2.1223) | 0.6775 (0.6683-0.7014) | 27452 (27284-27644) |
| 64 | alg19-full | 25 | 0.7591 (0.7420-0.7896) | 2.4754 (2.4063-2.6045) | 0.7580 (0.7420-0.7923) | 27516 (27328-27716) |
| 64 | alg19-dedup | 25 | 0.7490 (0.7302-1.1553) | 2.3175 (2.2751-2.4036) | 0.1738 (0.1692-0.2106) | 26708 (26668-26916) |
| 256 | alg18 | 25 | 4.0003 (3.8394-4.3660) | 6.2938 (6.1263-6.8777) | 2.3885 (2.3418-2.4192) | 30180 (30036-30328) |
| 256 | alg19-full | 25 | 2.4709 (2.4057-2.5249) | 11.3312 (11.0037-11.6857) | 2.7074 (2.6774-2.8251) | 30624 (30516-30932) |
| 256 | alg19-dedup | 25 | 2.4359 (2.3679-2.5737) | 10.6633 (10.4678-11.0838) | 0.4599 (0.4510-0.4960) | 27668 (27388-27772) |
| 512 | alg18 | 15 | 7.8293 (7.5730-7.9901) | 12.3654 (12.2106-13.0853) | 4.6828 (4.6328-4.7714) | 33996 (33816-34196) |
| 512 | alg19-full | 15 | 4.9342 (4.8251-5.0230) | 24.2850 (23.7654-25.0531) | 5.3375 (5.2464-5.6744) | 34884 (34740-35076) |
| 512 | alg19-dedup | 15 | 4.8825 (4.7829-5.0033) | 23.1592 (22.8110-24.0678) | 0.8617 (0.8486-0.8782) | 28780 (28600-28960) |

## Cross-run consistency at 256 and 512

Per-run medians for each sweep, combined median, spread (max per-run median - min per-run median), relative spread (spread / combined median), and flags. Timing/RSS metrics are flagged when every run median is within 5% of the combined median; counters/deterministic fields are flagged only when exactly equal.

| Count | Variant | Metric | run1 | run2 | run3 | run4 | run5 | Combined | Spread | Rel spread | Within 5% / exact |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 256 | alg18 | sign_wall_seconds | 4.0068 | 4.0503 | 4.0469 | 3.9747 | 3.9488 | 4.0003 | 0.1015 | 2.54% | True |
| 256 | alg18 | verify_wall_seconds | 6.3689 | 6.3586 | 6.3602 | 6.1810 | 6.2712 | 6.2938 | 0.1879 | 2.99% | True |
| 256 | alg18 | zonemd_wall_seconds | 2.4103 | 2.3930 | 2.3935 | 2.3857 | 2.3687 | 2.3885 | 0.0416 | 1.74% | True |
| 256 | alg18 | verify_peak_rss_kib | 30328 | 30128 | 30168 | 30136 | 30296 | 30180 | 200 | 0.66% | True |
| 256 | alg18 | signed_zone_bytes | 1764894 | 1764894 | 1764894 | 1764894 | 1764894 | 1764894 | 0 | 0.00% | True |
| 256 | alg18 | total_rrsig_payload_bytes | 1258400 | 1258400 | 1258400 | 1258400 | 1258400 | 1258400 | 0 | 0.00% | True |
| 256 | alg18 | rrsig_count | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | full_rrsig_count | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% | True |
| 256 | alg18 | unique_signed_ladders | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% | True |
| 256 | alg18 | ml_dsa_sign_ops_model | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | verify_ml_dsa_ops_model | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | mint_ml_dsa_sign_calls_total | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | mint_openssl_sign_subprocess_launches | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | assay_mldsa_verify_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | assay_mldsa_pkey_convert_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | assay_mldsa_pkeyutl_verify_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg18 | assay_mldsa_verify_seconds | 5.5822 | 5.5314 | 5.5459 | 5.4027 | 5.4556 | 5.4813 | 0.1795 | 3.28% | True |
| 256 | alg18 | assay_assay_parse_zone_seconds | 0.5598 | 0.5612 | 0.5771 | 0.5575 | 0.5555 | 0.5607 | 0.0216 | 3.85% | True |
| 256 | alg18 | assay_signed_message_seconds | 0.0607 | 0.0597 | 0.0621 | 0.0585 | 0.0594 | 0.0599 | 0.0036 | 5.96% | True |
| 256 | alg18 | zonedup_zonedup_parse_zone_calls | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0.00% | True |
| 256 | alg18 | zonedup_zonedup_parse_zone_seconds | 2.2305 | 2.2218 | 2.2146 | 2.2139 | 2.1979 | 2.2146 | 0.0326 | 1.47% | True |
| 256 | alg19-full | sign_wall_seconds | 2.4880 | 2.4480 | 2.4910 | 2.4792 | 2.4389 | 2.4709 | 0.0521 | 2.11% | True |
| 256 | alg19-full | verify_wall_seconds | 11.4699 | 11.2960 | 11.4293 | 11.1726 | 11.3182 | 11.3312 | 0.2972 | 2.62% | True |
| 256 | alg19-full | zonemd_wall_seconds | 2.7200 | 2.7185 | 2.7029 | 2.7074 | 2.6994 | 2.7074 | 0.0206 | 0.76% | True |
| 256 | alg19-full | verify_peak_rss_kib | 30564 | 30564 | 30652 | 30624 | 30720 | 30624 | 156 | 0.51% | True |
| 256 | alg19-full | signed_zone_bytes | 2010902 | 2010902 | 2010902 | 2010902 | 2010902 | 2010902 | 0 | 0.00% | True |
| 256 | alg19-full | total_rrsig_payload_bytes | 1442400 | 1442400 | 1442400 | 1442400 | 1442400 | 1442400 | 0 | 0.00% | True |
| 256 | alg19-full | rrsig_count | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-full | full_rrsig_count | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-full | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% | True |
| 256 | alg19-full | unique_signed_ladders | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | mint_cshake128_calls_total | 1035 | 1035 | 1035 | 1035 | 1035 | 1035 | 0 | 0.00% | True |
| 256 | alg19-full | mint_cshake128_seconds | 2.0887 | 2.0659 | 2.1006 | 2.0898 | 2.0550 | 2.0752 | 0.0456 | 2.20% | True |
| 256 | alg19-full | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | assay_cshake128_calls_total | 5138 | 5138 | 5138 | 5138 | 5138 | 5138 | 0 | 0.00% | True |
| 256 | alg19-full | assay_keccak_f_calls | 10294 | 10294 | 10294 | 10294 | 10294 | 10294 | 0 | 0.00% | True |
| 256 | alg19-full | assay_cshake128_seconds | 10.5329 | 10.3332 | 10.4887 | 10.2351 | 10.3970 | 10.3970 | 0.2978 | 2.86% | True |
| 256 | alg19-full | assay_proof_root_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-full | assay_proof_root_seconds | 10.5537 | 10.3538 | 10.5097 | 10.2554 | 10.4174 | 10.4174 | 0.2983 | 2.86% | True |
| 256 | alg19-full | assay_mtl_verify_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-full | assay_mtl_verify_seconds | 10.5815 | 10.3821 | 10.5365 | 10.2814 | 10.4428 | 10.4428 | 0.3001 | 2.87% | True |
| 256 | alg19-full | assay_mtl_preverify_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-full | assay_parse_signature_calls | 1040 | 1040 | 1040 | 1040 | 1040 | 1040 | 0 | 0.00% | True |
| 256 | alg19-full | assay_parse_signed_ladder_calls | 1040 | 1040 | 1040 | 1040 | 1040 | 1040 | 0 | 0.00% | True |
| 256 | alg19-full | assay_parse_signed_ladder_seconds | 0.0241 | 0.0241 | 0.0244 | 0.0233 | 0.0231 | 0.0239 | 0.0013 | 5.40% | True |
| 256 | alg19-full | assay_mldsa_verify_seconds | 0.0340 | 0.0337 | 0.0345 | 0.0332 | 0.0320 | 0.0336 | 0.0025 | 7.44% | True |
| 256 | alg19-full | assay_assay_parse_zone_seconds | 0.6535 | 0.6287 | 0.6251 | 0.6235 | 0.6240 | 0.6273 | 0.0299 | 4.77% | True |
| 256 | alg19-full | assay_signed_message_seconds | 0.0548 | 0.0545 | 0.0543 | 0.0530 | 0.0522 | 0.0543 | 0.0027 | 4.89% | True |
| 256 | alg19-full | assay_ladder_cache_hits | 1037 | 1037 | 1037 | 1037 | 1037 | 1037 | 0 | 0.00% | True |
| 256 | alg19-full | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-full | assay_parse_signature_full_calls | 1040 | 1040 | 1040 | 1040 | 1040 | 1040 | 0 | 0.00% | True |
| 256 | alg19-full | zonedup_zonedup_parse_zone_calls | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0.00% | True |
| 256 | alg19-full | zonedup_zonedup_parse_zone_seconds | 2.5480 | 2.5487 | 2.5321 | 2.5346 | 2.5275 | 2.5358 | 0.0213 | 0.84% | True |
| 256 | alg19-dedup | sign_wall_seconds | 2.4186 | 2.4822 | 2.4583 | 2.4301 | 2.4359 | 2.4359 | 0.0636 | 2.61% | True |
| 256 | alg19-dedup | verify_wall_seconds | 10.7815 | 10.7069 | 10.8171 | 10.6076 | 10.6502 | 10.6633 | 0.2095 | 1.96% | True |
| 256 | alg19-dedup | zonemd_wall_seconds | 0.4675 | 0.4594 | 0.4585 | 0.4577 | 0.4600 | 0.4599 | 0.0098 | 2.14% | True |
| 256 | alg19-dedup | verify_peak_rss_kib | 27676 | 27488 | 27488 | 27668 | 27680 | 27668 | 192 | 0.69% | True |
| 256 | alg19-dedup | signed_zone_bytes | 248966 | 248966 | 248966 | 248966 | 248966 | 248966 | 0 | 0.00% | True |
| 256 | alg19-dedup | total_rrsig_payload_bytes | 120948 | 120948 | 120948 | 120948 | 120948 | 120948 | 0 | 0.00% | True |
| 256 | alg19-dedup | rrsig_count | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-dedup | full_rrsig_count | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | condensed_rrsig_count | 517 | 517 | 517 | 517 | 517 | 517 | 0 | 0.00% | True |
| 256 | alg19-dedup | unique_signed_ladders | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | mint_cshake128_calls_total | 1035 | 1035 | 1035 | 1035 | 1035 | 1035 | 0 | 0.00% | True |
| 256 | alg19-dedup | mint_cshake128_seconds | 2.0487 | 2.0914 | 2.0577 | 2.0621 | 2.0575 | 2.0618 | 0.0427 | 2.07% | True |
| 256 | alg19-dedup | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_cshake128_calls_total | 5138 | 5138 | 5138 | 5138 | 5138 | 5138 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_keccak_f_calls | 10294 | 10294 | 10294 | 10294 | 10294 | 10294 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_cshake128_seconds | 10.3612 | 10.2684 | 10.3586 | 10.1914 | 10.2420 | 10.2454 | 0.1699 | 1.66% | True |
| 256 | alg19-dedup | assay_proof_root_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_proof_root_seconds | 10.3821 | 10.2888 | 10.3799 | 10.2111 | 10.2611 | 10.2659 | 0.1710 | 1.67% | True |
| 256 | alg19-dedup | assay_mtl_verify_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_mtl_verify_seconds | 10.3933 | 10.3007 | 10.3911 | 10.2220 | 10.2717 | 10.2775 | 0.1713 | 1.67% | True |
| 256 | alg19-dedup | assay_mtl_preverify_calls | 520 | 520 | 520 | 520 | 520 | 520 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_parse_signature_calls | 1040 | 1040 | 1040 | 1040 | 1040 | 1040 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_parse_signed_ladder_calls | 6 | 6 | 6 | 6 | 6 | 6 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0002 | 0.0003 | 0.0002 | 0.0002 | 0.0002 | 0.0002 | 0.0001 | 40.02% | False |
| 256 | alg19-dedup | assay_mldsa_verify_seconds | 0.0318 | 0.0344 | 0.0337 | 0.0324 | 0.0317 | 0.0326 | 0.0027 | 8.23% | False |
| 256 | alg19-dedup | assay_assay_parse_zone_seconds | 0.1372 | 0.1374 | 0.1378 | 0.1360 | 0.1371 | 0.1371 | 0.0018 | 1.30% | True |
| 256 | alg19-dedup | assay_signed_message_seconds | 0.0535 | 0.0560 | 0.0550 | 0.0533 | 0.0527 | 0.0535 | 0.0033 | 6.21% | True |
| 256 | alg19-dedup | assay_ladder_cache_hits | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_condensed_candidate_ladders_examined | 517 | 517 | 517 | 517 | 517 | 517 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_parse_signature_full_calls | 6 | 6 | 6 | 6 | 6 | 6 | 0 | 0.00% | True |
| 256 | alg19-dedup | assay_parse_signature_condensed_calls | 1034 | 1034 | 1034 | 1034 | 1034 | 1034 | 0 | 0.00% | True |
| 256 | alg19-dedup | zonedup_zonedup_parse_zone_calls | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0.00% | True |
| 256 | alg19-dedup | zonedup_zonedup_parse_zone_seconds | 0.3117 | 0.3052 | 0.3051 | 0.3050 | 0.3037 | 0.3052 | 0.0080 | 2.62% | True |
| 512 | alg18 | sign_wall_seconds | 7.8293 | 7.8502 | 7.7061 | 7.7724 | 7.8607 | 7.8293 | 0.1546 | 1.97% | True |
| 512 | alg18 | verify_wall_seconds | 12.2378 | 12.4111 | 12.5036 | 12.2850 | 12.3624 | 12.3654 | 0.2658 | 2.15% | True |
| 512 | alg18 | zonemd_wall_seconds | 4.6828 | 4.7053 | 4.6618 | 4.6627 | 4.7388 | 4.6828 | 0.0770 | 1.64% | True |
| 512 | alg18 | verify_peak_rss_kib | 33984 | 34000 | 34004 | 34000 | 33964 | 33996 | 40 | 0.12% | True |
| 512 | alg18 | signed_zone_bytes | 3498926 | 3498926 | 3498926 | 3498926 | 3498926 | 3498926 | 0 | 0.00% | True |
| 512 | alg18 | total_rrsig_payload_bytes | 2497440 | 2497440 | 2497440 | 2497440 | 2497440 | 2497440 | 0 | 0.00% | True |
| 512 | alg18 | rrsig_count | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | full_rrsig_count | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% | True |
| 512 | alg18 | unique_signed_ladders | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% | True |
| 512 | alg18 | ml_dsa_sign_ops_model | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | verify_ml_dsa_ops_model | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | mint_ml_dsa_sign_calls_total | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | mint_openssl_sign_subprocess_launches | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | assay_mldsa_verify_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | assay_mldsa_pkey_convert_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | assay_mldsa_pkeyutl_verify_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg18 | assay_mldsa_verify_seconds | 10.7942 | 10.9318 | 11.0303 | 10.8395 | 10.9127 | 10.9086 | 0.2361 | 2.16% | True |
| 512 | alg18 | assay_assay_parse_zone_seconds | 1.1077 | 1.1181 | 1.0968 | 1.0938 | 1.1079 | 1.1012 | 0.0243 | 2.21% | True |
| 512 | alg18 | assay_signed_message_seconds | 0.1223 | 0.1305 | 0.1202 | 0.1182 | 0.1253 | 0.1223 | 0.0124 | 10.12% | False |
| 512 | alg18 | zonedup_zonedup_parse_zone_calls | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0.00% | True |
| 512 | alg18 | zonedup_zonedup_parse_zone_seconds | 4.4150 | 4.4301 | 4.3742 | 4.3893 | 4.4637 | 4.4150 | 0.0895 | 2.03% | True |
| 512 | alg19-full | sign_wall_seconds | 4.8686 | 4.9482 | 4.9502 | 4.9431 | 4.9342 | 4.9342 | 0.0815 | 1.65% | True |
| 512 | alg19-full | verify_wall_seconds | 24.8790 | 23.8606 | 24.0709 | 24.5106 | 24.3688 | 24.2850 | 1.0184 | 4.19% | True |
| 512 | alg19-full | zonemd_wall_seconds | 5.3580 | 5.3375 | 5.2912 | 5.3096 | 5.3567 | 5.3375 | 0.0668 | 1.25% | True |
| 512 | alg19-full | verify_peak_rss_kib | 35052 | 34872 | 34876 | 34984 | 34884 | 34884 | 180 | 0.52% | True |
| 512 | alg19-full | signed_zone_bytes | 4009126 | 4009126 | 4009126 | 4009126 | 4009126 | 4009126 | 0 | 0.00% | True |
| 512 | alg19-full | total_rrsig_payload_bytes | 2880096 | 2880096 | 2880096 | 2880096 | 2880096 | 2880096 | 0 | 0.00% | True |
| 512 | alg19-full | rrsig_count | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-full | full_rrsig_count | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-full | condensed_rrsig_count | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00% | True |
| 512 | alg19-full | unique_signed_ladders | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | mint_cshake128_calls_total | 2059 | 2059 | 2059 | 2059 | 2059 | 2059 | 0 | 0.00% | True |
| 512 | alg19-full | mint_cshake128_seconds | 4.2614 | 4.3307 | 4.3251 | 4.3243 | 4.3229 | 4.3229 | 0.0693 | 1.60% | True |
| 512 | alg19-full | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | assay_cshake128_calls_total | 11282 | 11282 | 11282 | 11282 | 11282 | 11282 | 0 | 0.00% | True |
| 512 | alg19-full | assay_keccak_f_calls | 22582 | 22582 | 22582 | 22582 | 22582 | 22582 | 0 | 0.00% | True |
| 512 | alg19-full | assay_cshake128_seconds | 23.1374 | 22.1074 | 22.3215 | 22.7583 | 22.6111 | 22.5181 | 1.0299 | 4.57% | True |
| 512 | alg19-full | assay_proof_root_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-full | assay_proof_root_seconds | 23.1810 | 22.1508 | 22.3666 | 22.8052 | 22.6559 | 22.5645 | 1.0302 | 4.57% | True |
| 512 | alg19-full | assay_mtl_verify_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-full | assay_mtl_verify_seconds | 23.2385 | 22.2065 | 22.4236 | 22.8661 | 22.7156 | 22.6296 | 1.0320 | 4.56% | True |
| 512 | alg19-full | assay_mtl_preverify_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-full | assay_parse_signature_calls | 2064 | 2064 | 2064 | 2064 | 2064 | 2064 | 0 | 0.00% | True |
| 512 | alg19-full | assay_parse_signed_ladder_calls | 2064 | 2064 | 2064 | 2064 | 2064 | 2064 | 0 | 0.00% | True |
| 512 | alg19-full | assay_parse_signed_ladder_seconds | 0.0459 | 0.0462 | 0.0477 | 0.0473 | 0.0479 | 0.0472 | 0.0020 | 4.26% | True |
| 512 | alg19-full | assay_mldsa_verify_seconds | 0.0362 | 0.0360 | 0.0359 | 0.0361 | 0.0355 | 0.0360 | 0.0006 | 1.78% | True |
| 512 | alg19-full | assay_assay_parse_zone_seconds | 1.2495 | 1.2473 | 1.2449 | 1.2503 | 1.2525 | 1.2491 | 0.0076 | 0.61% | True |
| 512 | alg19-full | assay_signed_message_seconds | 0.1035 | 0.1057 | 0.1084 | 0.1096 | 0.1057 | 0.1057 | 0.0062 | 5.83% | True |
| 512 | alg19-full | assay_ladder_cache_hits | 2061 | 2061 | 2061 | 2061 | 2061 | 2061 | 0 | 0.00% | True |
| 512 | alg19-full | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-full | assay_parse_signature_full_calls | 2064 | 2064 | 2064 | 2064 | 2064 | 2064 | 0 | 0.00% | True |
| 512 | alg19-full | zonedup_zonedup_parse_zone_calls | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0.00% | True |
| 512 | alg19-full | zonedup_zonedup_parse_zone_seconds | 5.0681 | 5.0453 | 5.0185 | 5.0324 | 5.0826 | 5.0453 | 0.0641 | 1.27% | True |
| 512 | alg19-dedup | sign_wall_seconds | 4.8799 | 4.9213 | 4.8178 | 4.9609 | 4.9726 | 4.8825 | 0.1548 | 3.17% | True |
| 512 | alg19-dedup | verify_wall_seconds | 23.2044 | 23.5546 | 23.2864 | 23.0853 | 23.1293 | 23.1592 | 0.4693 | 2.03% | True |
| 512 | alg19-dedup | zonemd_wall_seconds | 0.8632 | 0.8633 | 0.8713 | 0.8492 | 0.8588 | 0.8617 | 0.0220 | 2.56% | True |
| 512 | alg19-dedup | verify_peak_rss_kib | 28772 | 28780 | 28792 | 28736 | 28880 | 28780 | 144 | 0.50% | True |
| 512 | alg19-dedup | signed_zone_bytes | 502294 | 502294 | 502294 | 502294 | 502294 | 502294 | 0 | 0.00% | True |
| 512 | alg19-dedup | total_rrsig_payload_bytes | 249972 | 249972 | 249972 | 249972 | 249972 | 249972 | 0 | 0.00% | True |
| 512 | alg19-dedup | rrsig_count | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-dedup | full_rrsig_count | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | condensed_rrsig_count | 1029 | 1029 | 1029 | 1029 | 1029 | 1029 | 0 | 0.00% | True |
| 512 | alg19-dedup | unique_signed_ladders | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | ml_dsa_sign_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | verify_ml_dsa_ops_model | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | mint_ml_dsa_sign_calls_total | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | mint_openssl_sign_subprocess_launches | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | mint_cshake128_calls_total | 2059 | 2059 | 2059 | 2059 | 2059 | 2059 | 0 | 0.00% | True |
| 512 | alg19-dedup | mint_cshake128_seconds | 4.3129 | 4.3494 | 4.2528 | 4.2948 | 4.3902 | 4.3005 | 0.1373 | 3.19% | True |
| 512 | alg19-dedup | assay_mldsa_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_mldsa_pkey_convert_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_mldsa_pkeyutl_verify_calls | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_cshake128_calls_total | 11282 | 11282 | 11282 | 11282 | 11282 | 11282 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_keccak_f_calls | 22582 | 22582 | 22582 | 22582 | 22582 | 22582 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_cshake128_seconds | 22.4867 | 22.7945 | 22.5581 | 22.3560 | 22.3897 | 22.4459 | 0.4385 | 1.95% | True |
| 512 | alg19-dedup | assay_proof_root_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_proof_root_seconds | 22.5301 | 22.8393 | 22.6022 | 22.4011 | 22.4356 | 22.4911 | 0.4382 | 1.95% | True |
| 512 | alg19-dedup | assay_mtl_verify_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_mtl_verify_seconds | 22.5521 | 22.8637 | 22.6247 | 22.4244 | 22.4599 | 22.5136 | 0.4393 | 1.95% | True |
| 512 | alg19-dedup | assay_mtl_preverify_calls | 1032 | 1032 | 1032 | 1032 | 1032 | 1032 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_parse_signature_calls | 2064 | 2064 | 2064 | 2064 | 2064 | 2064 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_parse_signed_ladder_calls | 6 | 6 | 6 | 6 | 6 | 6 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_parse_signed_ladder_seconds | 0.0002 | 0.0003 | 0.0002 | 0.0003 | 0.0003 | 0.0003 | 0.0001 | 26.59% | False |
| 512 | alg19-dedup | assay_mldsa_verify_seconds | 0.0360 | 0.0349 | 0.0360 | 0.0356 | 0.0362 | 0.0359 | 0.0013 | 3.66% | True |
| 512 | alg19-dedup | assay_assay_parse_zone_seconds | 0.2753 | 0.2730 | 0.2786 | 0.2692 | 0.2736 | 0.2747 | 0.0094 | 3.44% | True |
| 512 | alg19-dedup | assay_signed_message_seconds | 0.1070 | 0.1101 | 0.1084 | 0.1084 | 0.1107 | 0.1084 | 0.0037 | 3.40% | True |
| 512 | alg19-dedup | assay_ladder_cache_hits | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_ladder_cache_misses | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_ladder_cache_entries_retained | 3 | 3 | 3 | 3 | 3 | 3 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_condensed_candidate_ladders_examined | 1029 | 1029 | 1029 | 1029 | 1029 | 1029 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_parse_signature_full_calls | 6 | 6 | 6 | 6 | 6 | 6 | 0 | 0.00% | True |
| 512 | alg19-dedup | assay_parse_signature_condensed_calls | 2058 | 2058 | 2058 | 2058 | 2058 | 2058 | 0 | 0.00% | True |
| 512 | alg19-dedup | zonedup_zonedup_parse_zone_calls | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0.00% | True |
| 512 | alg19-dedup | zonedup_zonedup_parse_zone_seconds | 0.6154 | 0.6176 | 0.6244 | 0.6086 | 0.6156 | 0.6156 | 0.0159 | 2.58% | True |

## Per-run counter/operation medians at 256 and 512

Counters are identical across all five runs; table shows combined value and exact equality.

| Count | Variant | mint_ml_dsa_sign_calls_total | mint_openssl_sign_subprocess_launches | mint_cshake128_calls_total | assay_mldsa_verify_calls | assay_mldsa_pkey_convert_calls | assay_mldsa_pkeyutl_verify_calls | assay_cshake128_calls_total | assay_keccak_f_calls | assay_proof_root_calls | assay_mtl_verify_calls | assay_mtl_preverify_calls | assay_parse_signature_calls | assay_parse_signed_ladder_calls | assay_ladder_cache_hits | assay_ladder_cache_misses | assay_ladder_cache_entries_retained | assay_condensed_candidate_ladders_examined | assay_parse_signature_full_calls | assay_parse_signature_condensed_calls | zonedup_zonedup_parse_zone_calls | Counters across runs |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 256 | alg18 | 520 | 520 | n/a | 520 | 520 | 520 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | 1 | True |
| 256 | alg19-full | 3 | 3 | 1035 | 3 | 3 | 3 | 5138 | 10294 | 520 | 520 | 520 | 1040 | 1040 | 1037 | 3 | 3 | n/a | 1040 | n/a | 1 | True |
| 256 | alg19-dedup | 3 | 3 | 1035 | 3 | 3 | 3 | 5138 | 10294 | 520 | 520 | 520 | 1040 | 6 | 3 | 3 | 3 | 517 | 6 | 1034 | 1 | True |
| 512 | alg18 | 1032 | 1032 | n/a | 1032 | 1032 | 1032 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | 1 | True |
| 512 | alg19-full | 3 | 3 | 2059 | 3 | 3 | 3 | 11282 | 22582 | 1032 | 1032 | 1032 | 2064 | 2064 | 2061 | 3 | 3 | n/a | 2064 | n/a | 1 | True |
| 512 | alg19-dedup | 3 | 3 | 2059 | 3 | 3 | 3 | 11282 | 22582 | 1032 | 1032 | 1032 | 2064 | 6 | 3 | 3 | 3 | 1029 | 6 | 2058 | 1 | True |

## Combined statistics coverage

`summary.json` contains combined median/min/max/mean/stdev/n for every flattened metric at every count/variant, plus per-run derived stats, per-run medians and spread for every key metric, invariant evaluations and counter agreement. `combined.json` is the compact page-facing file with combined stats for the key metrics at every count/variant and cross-run median spreads. `raw/records.jsonl` holds all 345 tagged raw records; `raw/sources.json` records source paths and SHA-256 hashes (sources were read-only).

## Notes

- All five sweeps use the instrumented toolkit copy and sweep script; source run directories are read-only.
- Combined statistics pool recorded repeats only (warm-ups excluded): 25 per count/variant for 1,16,64,256 and 15 for 512.
- Counters must be exactly equal within and across all five runs; timing/RSS medians are reported with per-run spread.
- Merged raw records are tagged with sweep and sweep_dir; source manifest and SHA-256 hashes are in raw/sources.json.
