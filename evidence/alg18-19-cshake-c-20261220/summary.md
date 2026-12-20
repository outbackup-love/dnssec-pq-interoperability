# cSHAKE128 pure-Python and compiled-C diagnostic proof (algorithm 19)

> **LOCAL DIAGNOSTIC ONLY.** Not an upstream toolkit change. C helper is not shippable production code unless merged. Scope: identical hashes and successful verification with only the cSHAKE128 primitive moved to C change the verification time as measured below.

Generated 2026-12-20T10:21:25Z; Python 3.13.18; OpenSSL OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025); gcc (SUSE Linux) 16.2.1 20261106; platform Linux-7.3.6-2-default-x86_64-with-glibc2.44.

## Scope and method

- Base read-only instrumented toolkit: `<workdir>/instrumented/instrumented-toolkit`
- Diagnostic toolkit copy: `<workdir>/cshake-proof/toolkit`
- C source: `<workdir>/cshake-proof/csrc/mtlcshake.c`; shared library: `<workdir>/cshake-proof/toolkit/libmtlcshake.so`
- Compile: `gcc -O2 -shared -fPIC -Wall -Wextra -o toolkit/libmtlcshake.so csrc/mtlcshake.c`
- Assay command: `python3 toolkit/Assay <zone> --profile complete --require-algorithms 19 --at-time 20261220000000 --json --mtl-draft 07`
- Mode `python`: `MTL_CSHAKE_C` unset; `mldsa44.cshake128` unchanged pure-Python/hashlib path.
- Mode `c`: `MTL_CSHAKE_C=1`; `mldsa44.cshake128` calls `libmtlcshake.so` through ctypes and adds the C Keccak-f permutation count into the instrumented `keccak_f_calls` counter.
- One warm-up per mode/variant, then 5 recorded repeats; mode order alternates per repeat (odd repeat Python then C, even repeat C then Python); variant order flips on even repeats.
- Timers are Assay `mtl_counters` `time.perf_counter` timers; verify wall is an external `time.perf_counter` around the subprocess; peak RSS is `/usr/bin/time -f %M`. Nested timers are labelled subsets or residuals. Accounting residual = verify wall - (zone parse + canonicalise + ladder parse + ML-DSA verify + proof_root total).

## Differential proof (identical outputs)

Primitive differential: **1286 cases, 0 mismatches**; real-RRSIG proof roots: **3104 roots / 32840 cSHAKE128 calls, 0 mismatches**.

| Category | Cases | Mismatches |
|---|---:|---:|
| long_customization | 162 | 0 |
| random_1000 | 1000 | 0 |
| rate_boundaries | 96 | 0 |
| standard_vectors | 28 | 0 |

| Signed zone | Alg19 RRSIGs | Proof roots | Leaf hash calls | Internal hash calls | Total cSHAKE calls | Mismatches |
|---|---:|---:|---:|---:|---:|---:|
| alg19-dedup-256.signed | 520 | 520 | 520 | 4618 | 5138 | 0 |
| alg19-dedup-512.signed | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |
| alg19-full-256.signed | 520 | 520 | 520 | 4618 | 5138 | 0 |
| alg19-full-512.signed | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |

## Timed Assay results (medians, seconds; format median / min / max / stdev)

### Suite 256

| Variant | Mode | Verify wall s | Peak RSS KiB | Zone parse s | Canonicalise s | Ladder parse s | ML-DSA s | proof_root s | cSHAKE s | proof residual s | ML-DSA temp residual s | Additive sum s | Other residual s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| alg19-dedup-256 | python | 10.5593 / 10.5044 / 10.6081 / 0.0412 | 28108 / 27964 / 28348 / 142.4 | 0.1368 / 0.1351 / 0.1396 / 0.0017 | 0.0531 / 0.0528 / 0.0550 / 0.0009 | 0.0002 / 0.0002 / 0.0003 / 0.0000 | 0.0319 / 0.0306 / 0.0428 / 0.0050 | 10.1425 / 10.0666 / 10.1987 / 0.0523 | 10.1225 / 10.0465 / 10.1784 / 0.0522 | 0.0202 / 0.0199 / 0.0204 / 0.0002 | 0.0019 / 0.0017 / 0.0122 / 0.0046 | 10.3665 / 10.2911 / 10.4313 / 0.0537 | 0.1801 / 0.1759 / 0.2133 / 0.0158 |
| alg19-dedup-256 | c | 0.4880 / 0.4833 / 0.4987 / 0.0061 | 28332 / 28260 / 28348 / 36.7 | 0.1375 / 0.1334 / 0.1379 / 0.0019 | 0.0496 / 0.0488 / 0.0501 / 0.0005 | 0.0002 / 0.0002 / 0.0002 / 0.0000 | 0.0329 / 0.0316 / 0.0371 / 0.0025 | 0.0985 / 0.0933 / 0.1002 / 0.0031 | 0.0840 / 0.0793 / 0.0855 / 0.0028 | 0.0145 / 0.0141 / 0.0151 / 0.0004 | 0.0019 / 0.0019 / 0.0022 / 0.0002 | 0.3177 / 0.3119 / 0.3247 / 0.0049 | 0.1714 / 0.1679 / 0.1800 / 0.0046 |
| alg19-full-256 | python | 11.3004 / 11.0323 / 11.6345 / 0.2323 | 31136 / 31128 / 31296 / 86.7 | 0.6256 / 0.6098 / 0.6392 / 0.0110 | 0.0549 / 0.0518 / 0.0555 / 0.0015 | 0.0237 / 0.0228 / 0.0242 / 0.0006 | 0.0331 / 0.0324 / 0.3453 / 0.1395 | 10.3710 / 10.1128 / 10.4288 / 0.1302 | 10.3495 / 10.0919 / 10.4094 / 0.1304 | 0.0208 / 0.0194 / 0.0215 / 0.0008 | 0.0020 / 0.0019 / 0.3125 / 0.1389 | 11.1161 / 10.8491 / 11.4350 / 0.2249 | 0.1843 / 0.1795 / 0.1995 / 0.0083 |
| alg19-full-256 | c | 1.0018 / 0.9978 / 1.0255 / 0.0114 | 31324 / 30924 / 31428 / 207.4 | 0.6204 / 0.6186 / 0.6351 / 0.0077 | 0.0497 / 0.0493 / 0.0509 / 0.0006 | 0.0216 / 0.0215 / 0.0221 / 0.0002 | 0.0333 / 0.0321 / 0.0346 / 0.0011 | 0.0969 / 0.0954 / 0.1032 / 0.0031 | 0.0814 / 0.0805 / 0.0878 / 0.0030 | 0.0150 / 0.0149 / 0.0154 / 0.0002 | 0.0020 / 0.0018 / 0.0021 / 0.0001 | 0.8243 / 0.8191 / 0.8458 / 0.0108 | 0.1786 / 0.1726 / 0.1805 / 0.0034 |

Mode difference (C median minus Python median):

| Variant | Verify wall diff s | Verify wall ratio (C/Python) | cSHAKE diff s | cSHAKE ratio (C/Python) | proof_root diff s |
|---|---:|---:|---:|---:|---:|
| alg19-dedup-256 | -10.0713 | 0.0462 | -10.0385 | 0.0083 | -10.0440 |
| alg19-full-256 | -10.2986 | 0.0886 | -10.2681 | 0.0079 | -10.2741 |

Counters (identical across recorded repeats in each mode):

| Variant | Mode | cSHAKE calls | Keccak-f equivalent | proof_root calls | ML-DSA verify calls | ladder cache hits/misses |
|---|---|---:|---:|---:|---:|---:|
| alg19-dedup-256 | python | 5138 | 10294 | 520 | 3 | 3/3 |
| alg19-dedup-256 | c | 5138 | 10294 | 520 | 3 | 3/3 |
| alg19-full-256 | python | 5138 | 10294 | 520 | 3 | 1037/3 |
| alg19-full-256 | c | 5138 | 10294 | 520 | 3 | 1037/3 |

Suite 256 invariants: **PASS**

| Variant | Check | Actual | OK |
|---|---|---|---|
| alg19-dedup-256 | verify_ok_true_all_runs | True | True |
| alg19-dedup-256 | returncode_zero_all_runs | True | True |
| alg19-dedup-256 | assay_json_identical_python_vs_c | True | True |
| alg19-dedup-256 | common_counters_identical_python_vs_c | True | True |
| alg19-dedup-256 | cshake128_calls_total_eq_expected | True | True |
| alg19-dedup-256 | keccak_f_calls_eq_expected | True | True |
| alg19-dedup-256 | proof_root_calls_eq_expected | True | True |
| alg19-dedup-256 | counters_identical_across_repeats_per_mode | True | True |
| alg19-dedup-256 | alternating_mode_order_recorded | True | True |
| alg19-full-256 | verify_ok_true_all_runs | True | True |
| alg19-full-256 | returncode_zero_all_runs | True | True |
| alg19-full-256 | assay_json_identical_python_vs_c | True | True |
| alg19-full-256 | common_counters_identical_python_vs_c | True | True |
| alg19-full-256 | cshake128_calls_total_eq_expected | True | True |
| alg19-full-256 | keccak_f_calls_eq_expected | True | True |
| alg19-full-256 | proof_root_calls_eq_expected | True | True |
| alg19-full-256 | counters_identical_across_repeats_per_mode | True | True |
| alg19-full-256 | alternating_mode_order_recorded | True | True |

### Suite 512

| Variant | Mode | Verify wall s | Peak RSS KiB | Zone parse s | Canonicalise s | Ladder parse s | ML-DSA s | proof_root s | cSHAKE s | proof residual s | ML-DSA temp residual s | Additive sum s | Other residual s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| alg19-dedup-512 | python | 22.9653 / 22.8873 / 23.4815 / 0.2544 | 29352 / 29228 / 29544 / 125.7 | 0.2719 / 0.2703 / 0.2766 / 0.0024 | 0.1052 / 0.1044 / 0.1081 / 0.0015 | 0.0002 / 0.0002 / 0.0003 / 0.0000 | 0.0324 / 0.0311 / 0.0340 / 0.0011 | 22.2762 / 22.2213 / 22.8218 / 0.2655 | 22.2316 / 22.1761 / 22.7774 / 0.2659 | 0.0452 / 0.0444 / 0.0467 / 0.0009 | 0.0019 / 0.0018 / 0.0021 / 0.0001 | 22.6936 / 22.6299 / 23.2327 / 0.2647 | 0.2574 / 0.2488 / 0.2845 / 0.0144 |
| alg19-dedup-512 | c | 0.8541 / 0.8469 / 0.8662 / 0.0071 | 29520 / 29212 / 29536 / 141.2 | 0.2716 / 0.2702 / 0.2775 / 0.0029 | 0.0968 / 0.0964 / 0.0972 / 0.0003 | 0.0002 / 0.0002 / 0.0002 / 0.0000 | 0.0314 / 0.0311 / 0.0342 / 0.0014 | 0.2101 / 0.2089 / 0.2173 / 0.0038 | 0.1781 / 0.1768 / 0.1848 / 0.0037 | 0.0321 / 0.0317 / 0.0325 / 0.0003 | 0.0018 / 0.0018 / 0.0020 / 0.0001 | 0.6139 / 0.6085 / 0.6167 / 0.0032 | 0.2402 / 0.2384 / 0.2501 / 0.0046 |
| alg19-full-512 | python | 24.1369 / 23.8683 / 24.6736 / 0.2943 | 35376 / 35256 / 35452 / 77.7 | 1.2363 / 1.2203 / 1.2491 / 0.0106 | 0.1067 / 0.1052 / 0.1096 / 0.0020 | 0.0467 / 0.0459 / 0.0480 / 0.0009 | 0.0321 / 0.0317 / 0.0352 / 0.0017 | 22.4182 / 22.1870 / 22.9812 / 0.2947 | 22.3737 / 22.1434 / 22.9351 / 0.2938 | 0.0439 / 0.0430 / 0.0462 / 0.0012 | 0.0019 / 0.0018 / 0.0021 / 0.0001 | 23.8472 / 23.6052 / 24.4105 / 0.2966 | 0.2766 / 0.2631 / 0.2897 / 0.0126 |
| alg19-full-512 | c | 1.8921 / 1.8881 / 1.9413 / 0.0222 | 35616 / 35532 / 35644 / 56.5 | 1.2470 / 1.2330 / 1.2913 / 0.0223 | 0.0989 / 0.0963 / 0.1008 / 0.0016 | 0.0430 / 0.0421 / 0.0434 / 0.0005 | 0.0332 / 0.0318 / 0.0349 / 0.0011 | 0.2190 / 0.2147 / 0.2220 / 0.0027 | 0.1861 / 0.1815 / 0.1880 / 0.0025 | 0.0335 / 0.0329 / 0.0340 / 0.0004 | 0.0020 / 0.0019 / 0.0021 / 0.0001 | 1.6372 / 1.6340 / 1.6870 / 0.0222 | 0.2543 / 0.2537 / 0.2553 / 0.0006 |

Mode difference (C median minus Python median):

| Variant | Verify wall diff s | Verify wall ratio (C/Python) | cSHAKE diff s | cSHAKE ratio (C/Python) | proof_root diff s |
|---|---:|---:|---:|---:|---:|
| alg19-dedup-512 | -22.1111 | 0.0372 | -22.0536 | 0.0080 | -22.0661 |
| alg19-full-512 | -22.2449 | 0.0784 | -22.1876 | 0.0083 | -22.1992 |

Counters (identical across recorded repeats in each mode):

| Variant | Mode | cSHAKE calls | Keccak-f equivalent | proof_root calls | ML-DSA verify calls | ladder cache hits/misses |
|---|---|---:|---:|---:|---:|---:|
| alg19-dedup-512 | python | 11282 | 22582 | 1032 | 3 | 3/3 |
| alg19-dedup-512 | c | 11282 | 22582 | 1032 | 3 | 3/3 |
| alg19-full-512 | python | 11282 | 22582 | 1032 | 3 | 2061/3 |
| alg19-full-512 | c | 11282 | 22582 | 1032 | 3 | 2061/3 |

Suite 512 invariants: **PASS**

| Variant | Check | Actual | OK |
|---|---|---|---|
| alg19-dedup-512 | verify_ok_true_all_runs | True | True |
| alg19-dedup-512 | returncode_zero_all_runs | True | True |
| alg19-dedup-512 | assay_json_identical_python_vs_c | True | True |
| alg19-dedup-512 | common_counters_identical_python_vs_c | True | True |
| alg19-dedup-512 | cshake128_calls_total_eq_expected | True | True |
| alg19-dedup-512 | keccak_f_calls_eq_expected | True | True |
| alg19-dedup-512 | proof_root_calls_eq_expected | True | True |
| alg19-dedup-512 | counters_identical_across_repeats_per_mode | True | True |
| alg19-dedup-512 | alternating_mode_order_recorded | True | True |
| alg19-full-512 | verify_ok_true_all_runs | True | True |
| alg19-full-512 | returncode_zero_all_runs | True | True |
| alg19-full-512 | assay_json_identical_python_vs_c | True | True |
| alg19-full-512 | common_counters_identical_python_vs_c | True | True |
| alg19-full-512 | cshake128_calls_total_eq_expected | True | True |
| alg19-full-512 | keccak_f_calls_eq_expected | True | True |
| alg19-full-512 | proof_root_calls_eq_expected | True | True |
| alg19-full-512 | counters_identical_across_repeats_per_mode | True | True |
| alg19-full-512 | alternating_mode_order_recorded | True | True |

## Findings

- Differential: 1286 primitive cases across 4 categories, 0 mismatches; 4 signed zones, 32840 real-RRSIG cSHAKE128 calls compared, 0 proof-root mismatches.
- Zone proof-root differential: alg19-dedup-256.signed: 520 roots / 5138 cSHAKE calls / 0 mismatches; alg19-dedup-512.signed: 1032 roots / 11282 cSHAKE calls / 0 mismatches; alg19-full-256.signed: 520 roots / 5138 cSHAKE calls / 0 mismatches; alg19-full-512.signed: 1032 roots / 11282 cSHAKE calls / 0 mismatches.
- Timing alg19-dedup-256: Python cSHAKE median verify wall 10.5593s, C cSHAKE median verify wall 0.4880s, difference (C - Python) -10.0713s; cSHAKE128 timer median 10.1225s (Python) and 0.0840s (C).
- Timing alg19-full-256: Python cSHAKE median verify wall 11.3004s, C cSHAKE median verify wall 1.0018s, difference (C - Python) -10.2986s; cSHAKE128 timer median 10.3495s (Python) and 0.0814s (C).
- Timing alg19-dedup-512: Python cSHAKE median verify wall 22.9653s, C cSHAKE median verify wall 0.8541s, difference (C - Python) -22.1111s; cSHAKE128 timer median 22.2316s (Python) and 0.1781s (C).
- Timing alg19-full-512: Python cSHAKE median verify wall 24.1369s, C cSHAKE median verify wall 1.8921s, difference (C - Python) -22.2449s; cSHAKE128 timer median 22.3737s (Python) and 0.1861s (C).
- Invariants: PASS for all suites; recorded runs verify_ok true, expected call counts preserved per suite, common counters and Assay JSON identical between modes.

## Files

- `csrc/mtlcshake.c` - SP 800-185 cSHAKE128 / Keccak-f[1600] C helper with counters.
- `toolkit/libmtlcshake.so` - compiled shared library; `toolkit/` - diagnostic toolkit copy with patched `mldsa44.py`; other toolkit files copied unchanged.
- `patch-mldsa44-cshake-c.diff` - diff of `mldsa44.py` against the read-only instrumented toolkit.
- `scripts/diff_cshake.py` - differential primitive and real-RRSIG proof-root test.
- `scripts/timing_proof.py` - timed Assay runs, warmups, alternating repeats, counters/RSS capture.
- `scripts/build_summary.py` - summary and invariant builder.
- `raw/cshake_differential.json` - primitive and zone differential results.
- `raw/records-256.jsonl`, `raw/records-512.jsonl` - every warm-up and recorded run with counters/timers/paths.
- `raw/timing-counters/`, `raw/timing-rss/`, `logs/timing/` - raw per-run counter JSON, RSS files, stdout/stderr.
- `summary.json`, `summary.md` - this summary.

Notes: Timers overlap; `proof_root` contains `cSHAKE128`; `mtl_verify` is an overlapping reference. The accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code. `cshake128_calls_keccak_pure` exists only in Python mode; `cshake128_calls_c` and `keccak_f_c_calls` exist only in C mode; the common counters (including `cshake128_calls_total`, `keccak_f_calls`, `proof_root_calls`) match between modes.

