# cSHAKE128 C diagnostic v2: thread-safe counters and precomputed MTL prefix states

> **LOCAL DIAGNOSTIC ONLY.** Not an upstream toolkit change. Scope: thread-safe C counters, precomputed MTL leaf/interior prefix states, differential and concurrency proofs, and timed Assay comparison at 256/512 RRsets.

Generated 2026-12-20T13:41:53Z; Python 3.13.18; gcc (SUSE Linux) 16.2.1 20261106; platform `Linux-7.3.6-2-default-x86_64-with-glibc2.44`.

## What changed in the C helper

- Thread safety: no mutable process-global sponge state. Every sponge is a stack object; every public `_counted` call returns exact per-call counts in a caller-owned `mtl_counts_t { uint64_t keccak_f; uint64_t cshake128; }`. Optional aggregate counters use C11 `_Atomic uint64_t` relaxed `fetch_add`; `-DMTL_DISABLE_COUNTERS` compiles them out (aggregate accessors return 0, per-call struct counts remain exact).
- Prefix precompute: for `n=b""`, `s=b"MTLLEAF"` or `s=b"MTLINT"`, SP 800-185 `bytepad(encode_string(n) || encode_string(s), 168)` is exactly one 168-byte rate block (13 bytes for MTLLEAF, 12 bytes for MTLINT, plus zero padding to 168). The state after absorbing that block and applying `keccak_f` (`pos=0`) is built once at library load and stored read-only. Each prefix call clones the 25-word state, absorbs the message, applies suffix `0x04` + pad10*1 finalization, and squeezes. The generic path remains for arbitrary n/s and for the SP 800-185 `n=s=""` SHAKE128 rule (suffix `0x1f`).
- Permutation accounting: generic MTL call = 1 prefix-block `keccak_f` + data blocks (`floor(len/168)`) + 1 finalize block + squeeze blocks. Prefix call omits the prefix-block permutation: saving = 1 `keccak_f` per MTL call. Library load precomputes both labels with 2 `keccak_f` total (`mtl_prefix_setup_keccak_f() == 2`), reported separately as meta `cshake_c_prefix_setup_keccak_f`; per-call counters exclude setup.
- API: `mtl_cshake128` / `_counted`, `mtl_cshake128_mtlleaf[_counted]`, `mtl_cshake128_mtlint[_counted]`, `mtl_keccak_f_count`, `mtl_cshake128_count`, `mtl_counters_reset`, `mtl_prefix_setup_keccak_f`, `mtl_instrumentation_enabled`.

## Differential correctness

- Primitive cases: 1286, mismatches: 0 (python vs C generic vs C prefix, plus direct prefix API checks: 263 calls).
- Prefix-state matrix: 140 cases across empty/rate-boundary/multi-block messages and outlen 16/32/168/169/200, mismatches: 0.
- Real signed zones: 3104 proof roots / 32840 cSHAKE128 calls, mismatches: 0.

| Category | Cases | Mismatches |
|---|---:|---:|
| long_customization | 162 | 0 |
| random_1000 | 1000 | 0 |
| rate_boundaries | 96 | 0 |
| standard_vectors | 28 | 0 |

| Signed zone | Alg19 RRSIGs | Proof roots | Leaf calls | Internal calls | Total cSHAKE calls | Mismatches |
|---|---:|---:|---:|---:|---:|---:|
| alg19-dedup-256.signed | 520 | 520 | 520 | 4618 | 5138 | 0 |
| alg19-dedup-512.signed | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |
| alg19-full-256.signed | 520 | 520 | 520 | 4618 | 5138 | 0 |
| alg19-full-512.signed | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |

## Concurrency proof

- Direct ctypes threads, instrumentation enabled: 16 threads x 20 passes x 43 independent tasks = 13760 calls per run, 5 runs; per-call keccak_f sum 28160 = C11 atomic aggregate 28160, calls 13760 = aggregate 13760; errors: 0.
- Direct ctypes threads, instrumentation compiled out: 5 runs x 13760 calls; per-call counts exact; aggregate accessors return 0; errors: 0.
- All direct runs: 137600 calls, 0 errors, all_ok=True; prefix setup keccak_f=2 (enabled) and 2 (nocount).
- Wrapper `mldsa44.cshake128` concurrent threads: 5280 calls, output errors 0, C aggregate 10080 keccak_f / 5280 calls exact; Python counter deltas observed exact (True). Nocount wrapper run: 5280 calls, output errors 0.

## Timed Assay results (medians; median / min / max / stdev)

### Suite 256

| Variant | Mode | Verify wall s | Peak RSS KiB | Zone parse s | Canonicalise s | Ladder parse s | ML-DSA verify s | proof_root s | cSHAKE128 s | proof_root residual s | Additive sum s | Other residual s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| alg19-dedup-256 | python | 10.8077 / 10.5325 / 11.0899 / 0.2367 | 28144 / 28004 / 28392 / 149.8 | 0.1380 / 0.1357 / 0.1516 / 0.0066 | 0.0550 / 0.0526 / 0.0568 / 0.0018 | 0.0002 / 0.0002 / 0.0003 / 0.0001 | 0.0319 / 0.0307 / 0.0349 / 0.0016 | 10.3706 / 10.1380 / 10.6667 / 0.2273 | 10.3494 / 10.1173 / 10.6439 / 0.2265 | 0.0212 / 0.0204 / 0.0228 / 0.0009 | 10.6112 / 10.3572 / 10.8991 / 0.2305 | 0.1872 / 0.1753 / 0.1965 / 0.0090 |
| alg19-dedup-256 | c_generic | 0.4954 / 0.4823 / 0.5175 / 0.0132 | 28108 / 28000 / 28376 / 151.4 | 0.1372 / 0.1357 / 0.1441 / 0.0035 | 0.0500 / 0.0489 / 0.0528 / 0.0017 | 0.0002 / 0.0002 / 0.0002 / 0.0000 | 0.0336 / 0.0317 / 0.0344 / 0.0013 | 0.1038 / 0.0996 / 0.1062 / 0.0030 | 0.0886 / 0.0844 / 0.0903 / 0.0027 | 0.0152 / 0.0150 / 0.0159 / 0.0003 | 0.3232 / 0.3177 / 0.3343 / 0.0070 | 0.1732 / 0.1646 / 0.1832 / 0.0067 |
| alg19-dedup-256 | c_prefix | 0.4726 / 0.4625 / 0.4782 / 0.0066 | 28188 / 28100 / 28296 / 77.9 | 0.1369 / 0.1339 / 0.1425 / 0.0036 | 0.0498 / 0.0491 / 0.0504 / 0.0005 | 0.0002 / 0.0002 / 0.0002 / 0.0000 | 0.0321 / 0.0308 / 0.0331 / 0.0010 | 0.0792 / 0.0777 / 0.0804 / 0.0011 | 0.0639 / 0.0627 / 0.0650 / 0.0009 | 0.0150 / 0.0149 / 0.0157 / 0.0003 | 0.2990 / 0.2951 / 0.3034 / 0.0038 | 0.1720 / 0.1665 / 0.1778 / 0.0043 |
| alg19-full-256 | python | 11.3609 / 11.1421 / 11.4426 / 0.1185 | 31292 / 31128 / 31304 / 75.5 | 0.6259 / 0.6182 / 0.6303 / 0.0045 | 0.0537 / 0.0526 / 0.0561 / 0.0014 | 0.0244 / 0.0238 / 0.0256 / 0.0007 | 0.0320 / 0.0316 / 0.0339 / 0.0010 | 10.4409 / 10.1897 / 10.5163 / 0.1327 | 10.4206 / 10.1683 / 10.4942 / 0.1325 | 0.0212 / 0.0201 / 0.0220 / 0.0008 | 11.1778 / 10.9280 / 11.2522 / 0.1297 | 0.1904 / 0.1823 / 0.2141 / 0.0130 |
| alg19-full-256 | c_generic | 1.0199 / 1.0118 / 1.0313 / 0.0076 | 31320 / 31140 / 31328 / 81.0 | 0.6334 / 0.6276 / 0.6428 / 0.0057 | 0.0505 / 0.0486 / 0.0519 / 0.0012 | 0.0218 / 0.0213 / 0.0219 / 0.0002 | 0.0328 / 0.0313 / 0.0335 / 0.0009 | 0.1038 / 0.0973 / 0.1066 / 0.0037 | 0.0886 / 0.0825 / 0.0906 / 0.0034 | 0.0156 / 0.0148 / 0.0160 / 0.0005 | 0.8439 / 0.8339 / 0.8473 / 0.0058 | 0.1776 / 0.1760 / 0.1840 / 0.0032 |
| alg19-full-256 | c_prefix | 1.0117 / 0.9824 / 1.0382 / 0.0214 | 31388 / 31256 / 31544 / 131.0 | 0.6411 / 0.6206 / 0.6692 / 0.0210 | 0.0495 / 0.0485 / 0.0513 / 0.0010 | 0.0219 / 0.0214 / 0.0224 / 0.0004 | 0.0326 / 0.0315 / 0.0354 / 0.0016 | 0.0811 / 0.0777 / 0.0828 / 0.0020 | 0.0654 / 0.0625 / 0.0666 / 0.0016 | 0.0157 / 0.0152 / 0.0162 / 0.0004 | 0.8303 / 0.8043 / 0.8579 / 0.0222 | 0.1803 / 0.1743 / 0.1854 / 0.0041 |

Median differences (a - b) and ratios (a / b):

| Variant | Pair | Verify wall diff s | Ratio | proof_root diff s | cSHAKE diff s | RSS diff KiB |
|---|---|---:|---:|---:|---:|---:|
| alg19-dedup-256 | c_generic_minus_python | -10.3123 | 0.0458 | -10.2668 | -10.2608 | -36 |
| alg19-dedup-256 | c_prefix_minus_python | -10.3350 | 0.0437 | -10.2914 | -10.2855 | 44 |
| alg19-dedup-256 | c_prefix_minus_c_generic | -0.0228 | 0.9541 | -0.0246 | -0.0247 | 80 |
| alg19-full-256 | c_generic_minus_python | -10.3409 | 0.0898 | -10.3372 | -10.3320 | 28 |
| alg19-full-256 | c_prefix_minus_python | -10.3492 | 0.0891 | -10.3598 | -10.3552 | 96 |
| alg19-full-256 | c_prefix_minus_c_generic | -0.0082 | 0.9919 | -0.0227 | -0.0232 | 68 |

Counters (medians across 5 recorded repeats; identical across repeats):

| Variant | Mode | cSHAKE calls | Keccak-f per-call sum | per-call + 2 setup | C prefix calls | C generic calls | proof_root calls |
|---|---|---:|---:|---:|---:|---:|---:|
| alg19-dedup-256 | python | 5138 | 10294 | 10294 | 0 | 0 | 520 |
| alg19-dedup-256 | c_generic | 5138 | 10294 | 10296 | 0 | 5138 | 520 |
| alg19-dedup-256 | c_prefix | 5138 | 5156 | 5158 | 5138 | 0 | 520 |
| alg19-full-256 | python | 5138 | 10294 | 10294 | 0 | 0 | 520 |
| alg19-full-256 | c_generic | 5138 | 10294 | 10296 | 0 | 5138 | 520 |
| alg19-full-256 | c_prefix | 5138 | 5156 | 5158 | 5138 | 0 | 520 |

Suite 256 invariants: **PASS**


### Suite 512

| Variant | Mode | Verify wall s | Peak RSS KiB | Zone parse s | Canonicalise s | Ladder parse s | ML-DSA verify s | proof_root s | cSHAKE128 s | proof_root residual s | Additive sum s | Other residual s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| alg19-dedup-512 | python | 23.6381 / 22.9429 / 23.8048 / 0.3357 | 29324 / 29228 / 29412 / 74.8 | 0.2745 / 0.2730 / 0.3161 / 0.0189 | 0.1080 / 0.1053 / 0.1159 / 0.0042 | 0.0002 / 0.0002 / 0.0003 / 0.0000 | 0.0331 / 0.0324 / 0.3547 / 0.1437 | 22.9222 / 22.2708 / 23.1031 / 0.3365 | 22.8777 / 22.2270 / 23.0574 / 0.3359 | 0.0457 / 0.0438 / 0.0462 / 0.0011 | 23.3802 / 22.6841 / 23.5259 / 0.3313 | 0.2610 / 0.2579 / 0.2790 / 0.0086 |
| alg19-dedup-512 | c_generic | 0.8713 / 0.8608 / 0.9397 / 0.0318 | 29492 / 29316 / 29540 / 86.5 | 0.2753 / 0.2707 / 0.2865 / 0.0065 | 0.0978 / 0.0960 / 0.1187 / 0.0096 | 0.0002 / 0.0002 / 0.0002 / 0.0000 | 0.0324 / 0.0320 / 0.0342 / 0.0010 | 0.2184 / 0.2158 / 0.2634 / 0.0202 | 0.1850 / 0.1824 / 0.2223 / 0.0167 | 0.0335 / 0.0323 / 0.0411 / 0.0036 | 0.6333 / 0.6245 / 0.6854 / 0.0250 | 0.2408 / 0.2364 / 0.2544 / 0.0072 |
| alg19-dedup-512 | c_prefix | 0.8164 / 0.8118 / 0.8564 / 0.0185 | 29444 / 29252 / 29544 / 130.9 | 0.2770 / 0.2736 / 0.3160 / 0.0180 | 0.0977 / 0.0974 / 0.0980 / 0.0003 | 0.0002 / 0.0002 / 0.0002 / 0.0000 | 0.0325 / 0.0319 / 0.0358 / 0.0016 | 0.1719 / 0.1676 / 0.1740 / 0.0025 | 0.1379 / 0.1353 / 0.1409 / 0.0022 | 0.0333 / 0.0322 / 0.0340 / 0.0007 | 0.5780 / 0.5755 / 0.6180 / 0.0179 | 0.2373 / 0.2364 / 0.2387 / 0.0011 |
| alg19-full-512 | python | 24.5311 / 24.0195 / 24.9418 / 0.3443 | 35540 / 35404 / 35636 / 93.5 | 1.2384 / 1.2329 / 1.2592 / 0.0105 | 0.1062 / 0.1048 / 0.1097 / 0.0018 | 0.0471 / 0.0470 / 0.0483 / 0.0006 | 0.0334 / 0.0326 / 0.0386 / 0.0025 | 22.8227 / 22.3379 / 23.2008 / 0.3246 | 22.7772 / 22.2931 / 23.1555 / 0.3245 | 0.0453 / 0.0447 / 0.0456 / 0.0003 | 24.2581 / 23.7552 / 24.6518 / 0.3361 | 0.2676 / 0.2643 / 0.2900 / 0.0104 |
| alg19-full-512 | c_generic | 1.9044 / 1.8913 / 1.9172 / 0.0097 | 35644 / 35564 / 35836 / 128.8 | 1.2545 / 1.2464 / 1.2574 / 0.0045 | 0.0987 / 0.0965 / 0.1013 / 0.0020 | 0.0427 / 0.0420 / 0.0435 / 0.0005 | 0.0330 / 0.0321 / 0.0351 / 0.0012 | 0.2229 / 0.2147 / 0.2266 / 0.0046 | 0.1886 / 0.1814 / 0.1933 / 0.0044 | 0.0338 / 0.0332 / 0.0348 / 0.0007 | 1.6539 / 1.6387 / 1.6601 / 0.0089 | 0.2526 / 0.2497 / 0.2571 / 0.0028 |
| alg19-full-512 | c_prefix | 1.8304 / 1.8228 / 1.8698 / 0.0202 | 35616 / 35444 / 35816 / 160.8 | 1.2357 / 1.2321 / 1.2827 / 0.0213 | 0.0968 / 0.0966 / 0.0995 / 0.0012 | 0.0425 / 0.0420 / 0.0431 / 0.0004 | 0.0324 / 0.0322 / 0.0333 / 0.0004 | 0.1734 / 0.1700 / 0.1779 / 0.0031 | 0.1386 / 0.1365 / 0.1435 / 0.0028 | 0.0342 / 0.0335 / 0.0352 / 0.0006 | 1.5814 / 1.5758 / 1.6240 / 0.0206 | 0.2491 / 0.2458 / 0.2525 / 0.0027 |

Median differences (a - b) and ratios (a / b):

| Variant | Pair | Verify wall diff s | Ratio | proof_root diff s | cSHAKE diff s | RSS diff KiB |
|---|---|---:|---:|---:|---:|---:|
| alg19-dedup-512 | c_generic_minus_python | -22.7669 | 0.0369 | -22.7037 | -22.6928 | 168 |
| alg19-dedup-512 | c_prefix_minus_python | -22.8217 | 0.0345 | -22.7503 | -22.7398 | 120 |
| alg19-dedup-512 | c_prefix_minus_c_generic | -0.0548 | 0.9371 | -0.0465 | -0.0470 | -48 |
| alg19-full-512 | c_generic_minus_python | -22.6267 | 0.0776 | -22.5998 | -22.5886 | 104 |
| alg19-full-512 | c_prefix_minus_python | -22.7006 | 0.0746 | -22.6494 | -22.6387 | 76 |
| alg19-full-512 | c_prefix_minus_c_generic | -0.0739 | 0.9612 | -0.0495 | -0.0500 | -28 |

Counters (medians across 5 recorded repeats; identical across repeats):

| Variant | Mode | cSHAKE calls | Keccak-f per-call sum | per-call + 2 setup | C prefix calls | C generic calls | proof_root calls |
|---|---|---:|---:|---:|---:|---:|---:|
| alg19-dedup-512 | python | 11282 | 22582 | 22582 | 0 | 0 | 1032 |
| alg19-dedup-512 | c_generic | 11282 | 22582 | 22584 | 0 | 11282 | 1032 |
| alg19-dedup-512 | c_prefix | 11282 | 11300 | 11302 | 11282 | 0 | 1032 |
| alg19-full-512 | python | 11282 | 22582 | 22582 | 0 | 0 | 1032 |
| alg19-full-512 | c_generic | 11282 | 22582 | 22584 | 0 | 11282 | 1032 |
| alg19-full-512 | c_prefix | 11282 | 11300 | 11302 | 11282 | 0 | 1032 |

Suite 512 invariants: **PASS**

## Direct C ctypes benchmark on real proof call streams

One warm-up per variant plus 5 alternating repeats; medians seconds (min / max / stdev). Each suite processes both signed zones.

| Suite | Calls | Variant | Median s | Min / Max / Stdev |
|---|---:|---|---:|---:|
| 256 | 10276 | c_generic_enabled | 0.10211 | 0.09990 / 0.10410 / 0.00182 |
| 256 | 10276 | c_generic_nocount | 0.10031 | 0.09934 / 0.10252 / 0.00146 |
| 256 | 10276 | c_prefix_enabled | 0.05354 | 0.05237 / 0.05468 / 0.00100 |
| 256 | 10276 | c_prefix_nocount | 0.05256 | 0.05228 / 0.05396 / 0.00067 |
| 512 | 22564 | c_generic_enabled | 0.22102 | 0.21814 / 0.22180 / 0.00141 |
| 512 | 22564 | c_generic_nocount | 0.22126 | 0.21830 / 0.22245 / 0.00190 |
| 512 | 22564 | c_prefix_enabled | 0.11791 | 0.11735 / 0.11972 / 0.00098 |
| 512 | 22564 | c_prefix_nocount | 0.11627 | 0.11475 / 0.11851 / 0.00139 |

## Findings

- Differential: 1286 primitive cases across 4 categories, 0 mismatches; 4 signed zones, 3104 proof roots / 32840 real-RRSIG cSHAKE128 calls, 0 proof-root mismatches; prefix vs generic C path on all cases and 140 dedicated prefix-matrix cases: 0 mismatches.
- Prefix precompute: state after absorbing the 168-byte bytepad(encode_string(n)||encode_string(s),168) block and applying keccak_f (pos=0) is stored once per MTL label at library load; each call clones the 25-word state. Per-call keccak_f saving is 1 prefix-block permutation per MTL call; setup cost is 2 keccak_f total for both labels (reported by mtl_prefix_setup_keccak_f=2).
- Concurrency (direct ctypes): 137600 calls across 10 runs, 16 threads, 0 output/count errors; enabled C11 atomic aggregate exact on every run (keccak_f=28160, calls=13760 per run), compiled-out build returns 0 aggregate with exact per-call counts; wrapper threads: 5280 calls, 0 output errors, C aggregate exact 10080/5280, Python counters exact in this run.
- Timing alg19-dedup-256: verify wall median python 10.8077s, c_generic 0.4954s, c_prefix 0.4726s; cSHAKE median python 10.3494s, c_generic 0.0886s, c_prefix 0.0639s; per-call keccak_f python/generic/prefix = 10294/10294/5156.
- Timing alg19-full-256: verify wall median python 11.3609s, c_generic 1.0199s, c_prefix 1.0117s; cSHAKE median python 10.4206s, c_generic 0.0886s, c_prefix 0.0654s; per-call keccak_f python/generic/prefix = 10294/10294/5156.
- Timing alg19-dedup-512: verify wall median python 23.6381s, c_generic 0.8713s, c_prefix 0.8164s; cSHAKE median python 22.8777s, c_generic 0.1850s, c_prefix 0.1379s; per-call keccak_f python/generic/prefix = 22582/22582/11300.
- Timing alg19-full-512: verify wall median python 24.5311s, c_generic 1.9044s, c_prefix 1.8304s; cSHAKE median python 22.7772s, c_generic 0.1886s, c_prefix 0.1386s; per-call keccak_f python/generic/prefix = 22582/22582/11300.

## Files

- `csrc/mtlcshake.c` - updated C helper; `csrc/mtlcshake-original.c` - prior cshake-proof C source (read-only reference copy).
- `toolkit/libmtlcshake.so` - compiled instrumentation-enabled library; `toolkit/libmtlcshake_nocount.so` - `-DMTL_DISABLE_COUNTERS` build.
- `toolkit/mldsa44.py` - patched diagnostic copy (`MTL_CSHAKE_C=generic|prefix`); other toolkit files copied unchanged.
- `patch-mldsa44-cshake-c.diff`, `patch-mtlcshake-v2.diff` - diffs against base instrumented toolkit and prior C source.
- `scripts/diff_cshake_v2.py`, `scripts/concurrency_test.py`, `scripts/concurrency_wrapper_test.py`, `scripts/timing_proof_v2.py`, `scripts/bench_c_direct.py`, `scripts/build_summary_v2.py`.
- `raw/cshake_differential_v2.json`, `raw/concurrency_test.json`, `raw/concurrency_wrapper_test_*.json`, `raw/bench_c_direct.json`, `raw/records-{256,512}.jsonl`, `raw/timing-counters/`, `raw/timing-rss/`, `logs/`.
- `summary.json`, `summary.md`, `SHA256SUMS`.

Notes and caveats:
- Timers overlap: proof_root includes cshake128; additive sum = zone parse + canonicalise + ladder parse + mldsa verify + proof_root; other residual includes process startup/import/signature parsing/Assay output.
- Host load average was 3.5 on 24 CPUs during timing and an unrelated drives python3 process was using ~100% of one core; alternating repeat order was used. Recorded repeats only; warmups excluded from statistics.
- Python baseline uses hashlib.shake_128 for n=s="" and pure-Python keccak for MTL labels; zone workloads use MTL labels.
- Direct ctypes benchmark times real proof call streams from both zones per suite (10276 calls for 256, 22564 for 512) and reuses preallocated output buffers; outputs are not compared inside its timed loop (differential covers correctness).
- Python mtl_counters dict counter updates observed exact in the concurrent wrapper run; the C helper per-call mtl_counts_t and C11 atomic aggregate counters are the thread-safety guarantee (Python counter helper is unchanged).
- The 2 keccak_f prefix setup permutations run at library load; in c_generic mode they are paid but unused. Net saving per process is 5138 - 2 = 5136 keccak_f at 256 and 11282 - 2 = 11280 at 512 relative to a generic helper without setup.

