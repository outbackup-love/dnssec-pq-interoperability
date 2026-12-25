# Algorithm 18 and 19 MTL measurements

Status: 2026-12-21, toolkit 0.4.2. Sections dated 2026-12-20 record 0.3.24 to 0.4.1 measurements; the parsing profile and integrated native backend are recorded below. The single-run table is the first-run
capture from `evidence/alg18-19-mtl-measurements-20261220/` (recorded on
toolkit 0.3.24). The repeated instrumented sweeps ran on an instrumented copy
of toolkit 0.3.25 (HEAD `2a4c617`); 0.4.0 ships the same instrumentation and
`tools/measure-mtl.py` options. Host: R710, Intel Xeon X5675, Python 3.13.18,
OpenSSL 3.5.3.

Toolkit timings are local observations. Separate sections cover measured
counters and component timers, a local C cSHAKE128 diagnostic (merged as optional native backend in 0.4.2), a 0.4.2 parsing profile, offline patched
BIND `dnssec-verify` timings on Love and live DNS wire observations. None are
resolver throughput benchmarks.

## Method

`tools/measure-mtl.py` generates `bench.mtl.test.` with 1, 16, 64, 256 or 512
distinct A RRsets, fixed public ML-DSA-44 test keys (KSK seed `0001...1e1f`,
ZSK seed `2021...3e3f`), dual ZONEMD (SHA-384 and SHA-512), and signs three
variants with Mint:

- algorithm 18 (`--algorithm 18`);
- algorithm 19 draft 07 full signatures (`--mtl-draft 07`);
- algorithm 19 draft 07 deduplicated fixture (`--mtl-draft 07 --mtl-dedup`).

Each signed zone is verified with `Assay --profile complete --require-algorithms
<N> --at-time 20261220000000` (with `--mtl-draft 07` for algorithm 19), and its
ZONEMD with `ZonedUp --require-all`. Wall times include Python and OpenSSL
process startup. The operation model counts one signing operation per
algorithm-18 RRSIG and one per unique algorithm-19 signed ladder; verification
counts one ML-DSA verification per algorithm-18 RRSIG and one per unique
retained algorithm-19 ladder, with a Merkle proof check for every RRSIG.
Measured counters are collected per process through `MTL_COUNTERS_OUT`.

Reproduce a five-round instrumented sweep:

```sh
python3 tools/measure-mtl.py --work-dir ./work/measure \
  --counts 1,16,64,256,512 --warmup 1 --repeats 5 --repeats-512 3 \
  --seed 20261220 \
  --out-json ./work/measure.json --out-md ./work/measure.md
```

## First run, toolkit 0.3.24, single shot

| Input RRsets | Variant | Sign s | RRSIGs | Full/condensed | Unique ladders | RRSIG payload KiB | Zone KiB | Verify s | Peak RSS KiB | ZONEMD s |
|---:|---|---:|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | alg18 | 0.1928 | 10 | 10/0 | 0 | 23.63 | 36.75 | 0.2356 | 26132 | 0.1113 |
| 1 | alg19-full | 0.1905 | 10 | 10/0 | 3 | 25.45 | 39.17 | 0.2503 | 26132 | 0.1154 |
| 1 | alg19-dedup | 0.1962 | 10 | 3/7 | 3 | 8.42 | 16.47 | 0.2419 | 26148 | 0.0851 |
| 16 | alg18 | 0.4028 | 40 | 40/0 | 0 | 94.53 | 135.96 | 0.5788 | 26340 | 0.2414 |
| 16 | alg19-full | 0.327 | 40 | 40/0 | 3 | 105.34 | 150.33 | 0.6278 | 26340 | 0.2666 |
| 16 | alg19-dedup | 0.3141 | 40 | 3/37 | 3 | 12.99 | 27.18 | 0.6059 | 26116 | 0.1043 |
| 64 | alg18 | 1.103 | 136 | 136/0 | 0 | 321.41 | 453.44 | 1.713 | 27156 | 0.6764 |
| 64 | alg19-full | 0.74 | 136 | 136/0 | 3 | 363.59 | 509.68 | 2.4098 | 27408 | 0.7963 |
| 64 | alg19-dedup | 0.7755 | 136 | 3/133 | 3 | 31.61 | 67.04 | 2.3567 | 26696 | 0.1695 |
| 256 | alg18 | 3.9167 | 520 | 520/0 | 0 | 1228.91 | 1723.53 | 6.1951 | 29872 | 2.4002 |
| 256 | alg19-full | 2.4404 | 520 | 520/0 | 3 | 1408.59 | 1963.77 | 11.1507 | 30248 | 2.6886 |
| 256 | alg19-dedup | 2.4217 | 520 | 3/517 | 3 | 118.11 | 243.13 | 10.5684 | 27296 | 0.4502 |

## Five independent instrumented sweeps, combined

Each sweep used one unrecorded warm-up per count and variant, then 69 recorded
runs: counts 1, 16, 64, 256 and 512; variants alg18, alg19-full and
alg19-dedup; five repeats per count for 1 to 256 and three for 512; variant
order shuffled per repeat. Master seeds: 20261220, 2026122002, 2026122003,
2026122004 and 2026122005. Total: 75 warm-up runs and 345 recorded runs, with
n = 25 for counts 1/16/64/256 and n = 15 for 512 per variant. All runs passed
sign, Assay verify and ZonedUp; 7,280 independent counter checks had 0
mismatches; counters were identical across repeats and across all five sweeps.

Combined medians with minimum to maximum in parentheses, seconds (RSS KiB):

| Count | Variant | n | Sign s | Verify s | ZONEMD s | Peak RSS KiB |
|---:|---|---:|---|---|---|---|
| 1 | alg18 | 25 | 0.1951 (0.1869 to 0.2247) | 0.2362 (0.2281 to 0.6918) | 0.1144 (0.1119 to 0.1223) | 26520 (26432 to 26776) |
| 1 | alg19-full | 25 | 0.1998 (0.1927 to 0.2141) | 0.2516 (0.2407 to 0.2887) | 0.1192 (0.1154 to 0.5362) | 26532 (26396 to 26724) |
| 1 | alg19-dedup | 25 | 0.2012 (0.1924 to 0.2707) | 0.2437 (0.2383 to 0.3200) | 0.0891 (0.0850 to 0.0947) | 26524 (26472 to 26532) |
| 16 | alg18 | 25 | 0.4165 (0.4010 to 0.4762) | 0.5907 (0.5761 to 0.6429) | 0.2488 (0.2435 to 0.2582) | 26696 (26488 to 26900) |
| 16 | alg19-full | 25 | 0.3311 (0.3237 to 0.3738) | 0.6528 (0.6305 to 0.6664) | 0.2697 (0.2631 to 0.3064) | 26720 (26624 to 26948) |
| 16 | alg19-dedup | 25 | 0.3253 (0.3177 to 0.3783) | 0.6121 (0.5905 to 0.6685) | 0.1083 (0.1046 to 0.1440) | 26524 (26300 to 26744) |
| 64 | alg18 | 25 | 1.1240 (1.0842 to 1.1752) | 1.7284 (1.6856 to 2.1223) | 0.6775 (0.6683 to 0.7014) | 27452 (27284 to 27644) |
| 64 | alg19-full | 25 | 0.7591 (0.7420 to 0.7896) | 2.4754 (2.4063 to 2.6045) | 0.7580 (0.7420 to 0.7923) | 27516 (27328 to 27716) |
| 64 | alg19-dedup | 25 | 0.7490 (0.7302 to 1.1553) | 2.3175 (2.2751 to 2.4036) | 0.1738 (0.1692 to 0.2106) | 26708 (26668 to 26916) |
| 256 | alg18 | 25 | 4.0003 (3.8394 to 4.3660) | 6.2938 (6.1263 to 6.8777) | 2.3885 (2.3418 to 2.4192) | 30180 (30036 to 30328) |
| 256 | alg19-full | 25 | 2.4709 (2.4057 to 2.5249) | 11.3312 (11.0037 to 11.6857) | 2.7074 (2.6774 to 2.8251) | 30624 (30516 to 30932) |
| 256 | alg19-dedup | 25 | 2.4359 (2.3679 to 2.5737) | 10.6633 (10.4678 to 11.0838) | 0.4599 (0.4510 to 0.4960) | 27668 (27388 to 27772) |
| 512 | alg18 | 15 | 7.8293 (7.5730 to 7.9901) | 12.3654 (12.2106 to 13.0853) | 4.6828 (4.6328 to 4.7714) | 33996 (33816 to 34196) |
| 512 | alg19-full | 15 | 4.9342 (4.8251 to 5.0230) | 24.2850 (23.7654 to 25.0531) | 5.3375 (5.2464 to 5.6744) | 34884 (34740 to 35076) |
| 512 | alg19-dedup | 15 | 4.8825 (4.7829 to 5.0033) | 23.1592 (22.8110 to 24.0678) | 0.8617 (0.8486 to 0.8782) | 28780 (28600 to 28960) |

Sizes are deterministic for a count and variant. At 256 RRsets the RRSIG
payload is 1,258,400 bytes (alg18), 1,442,400 bytes (alg19-full) and 120,948
bytes (alg19-dedup), with signed zone sizes 1,764,894, 2,010,902 and 248,966
bytes; 520 RRSIGs are written in each form, with 520/0/0 full/condensed for
alg18, 520/0 for alg19-full and 3/517 for alg19-dedup and three unique ladders
for algorithm 19. Dedup payload is 8.39% of the full payload and 9.61% of the
algorithm 18 payload.

Per-sweep verify medians at 256 RRsets (sweeps 1 to 5): alg18 6.3689, 6.3586,
6.3602, 6.1810, 6.2712; alg19-full 11.4699, 11.2960, 11.4293, 11.1726, 11.3182;
alg19-dedup 10.7815, 10.7069, 10.8171, 10.6076, 10.6502.

## Measured counters and component timers

`mtl_counters.py` is enabled only when `MTL_COUNTERS_OUT` names a JSON output
path; `MTL_PROCESS_TAG` labels the process. When unset, no counter file is
written and Mint, Assay and ZonedUp output is byte-identical to toolkit 0.3.25
on a deterministic fixture. Counters are plain integers; timers use
`time.perf_counter()`. Counters cover ML-DSA sign and verify calls, OpenSSL
`pkey` and `pkeyutl` subprocess launches, cSHAKE128 calls split by hashlib fast
path and pure-Python Keccak path, `keccak_f` calls, signature and signed-ladder
parses, ladder-cache lookups/hits/misses/retained entries, condensed candidate
ladders examined, `mtl_preverify`/`mtl_verify` calls and proof roots.

Measured counters at 256 RRsets (520 RRSIGs per variant, identical across all
25 repeats of each variant):

| Counter | Alg 18 | Alg 19 full | Alg 19 dedup |
|---|---:|---:|---:|
| ML-DSA sign calls, Mint | 520 | 3 | 3 |
| OpenSSL sign subprocess launches | 520 | 3 | 3 |
| Mint cSHAKE128 calls | 0 | 1,035 | 1,035 |
| Mint cSHAKE128 seconds | 0.0000 | 2.0752 | 2.0618 |
| ML-DSA verify calls, Assay | 520 | 3 | 3 |
| OpenSSL `pkey` + `pkeyutl` launches | 1,040 | 6 | 6 |
| cSHAKE128 calls | 0 | 5,138 | 5,138 |
| `keccak_f` permutations | 0 | 10,294 | 10,294 |
| Ladder cache lookups / hits / misses | 0 / 0 / 0 | 1,040 / 1,037 / 3 | 6 / 3 / 3 |
| Ladder cache entries retained | 0 | 3 | 3 |
| Signed-ladder parse calls | 0 | 1,040 | 6 |
| Signature parses, full / condensed | 0 / 0 | 1,040 / 0 | 6 / 1,034 |
| Condensed candidate ladders examined | 0 | 0 | 517 |
| `proof_root` calls | 0 | 520 | 520 |
| `mtl_preverify` / `mtl_verify` calls | 0 / 0 | 520 / 520 | 520 / 520 |
| Canonicalisation calls | 520 | 520 | 520 |

Every cSHAKE128 call with MTL labels runs the pure-Python Keccak path because
MTL passes `s=b'MTLLEAF'` or `s=b'MTLINT'`; the hashlib fast path count is 0.
At 512 RRsets the counters scale to 1,032 ML-DSA verify calls (alg18), 3 per
alg19 form, 11,282 cSHAKE128 calls, 22,582 `keccak_f` calls, 1,032 proof roots
and 1,029 condensed candidate ladders examined in dedup, with 1,032 full
RRSIGs for alg18/alg19-full and 3/1,029 full/condensed for dedup.

Exclusive measured verification seconds at 256 RRsets (combined medians across
25 repeats; residual holds unmeasured process startup, signature parse, cache
and coverage work):

| Phase | Alg 18 | Alg 19 full | Alg 19 dedup |
|---|---:|---:|---:|
| Zone parse | 0.5607 | 0.6273 | 0.1371 |
| Canonicalise `signed_message` | 0.0599 | 0.0543 | 0.0535 |
| Ladder parse | 0.0000 | 0.0239 | 0.0002 |
| ML-DSA verify | 5.4813 | 0.0336 | 0.0326 |
| Merkle `proof_root` | 0.0000 | 10.4174 | 10.2659 |
| Residual | 0.1920 | 0.1747 | 0.1739 |
| Verify wall | 6.2938 | 11.3312 | 10.6633 |

Nested measured values: algorithm 18 ML-DSA verify splits into 2.6758 s
`pkey` DER-to-PEM conversion, 2.5040 s `pkeyutl -verify` and file/temp
handling. Algorithm 19 `proof_root` carries a cSHAKE128 subset of 10.3970 s
(full) and 10.2454 s (dedup). ML-DSA verify is 0.0336 s and 0.0326 s over 3
calls. At 512 RRsets the combined medians for `proof_root` are 22.5645 s
(full) and 22.4911 s (dedup).

## cSHAKE128 C-helper diagnostic (v2) and 0.4.2 native backend

The v2 diagnostic measured on 0.3.25 evidence is now merged as the optional
native backend in 0.4.2 (`csrc/mtlcshake.c`, `--hash-backend python|native|auto`
in Assay and Chain-ganger; Python remains default). The original diagnostic
record below is retained as historical evidence. The v2 helper addresses review §8:
all sponge state is per call, per-call `mtl_counts_t` counters are returned by
the counted APIs, aggregate counters use C11 `_Atomic uint64_t` relaxed
increments, and `-DMTL_DISABLE_COUNTERS` compiles aggregate instrumentation
out. cSHAKE128 customization prefixes for `MTLLEAF` and `MTLINT` are absorbed
once into precomputed Keccak states (2 setup permutations total) and the state
is cloned per call; message absorption, finalisation and squeezing remain per
call.

Differential correctness: 1,286 primitive cases, 140 dedicated prefix-matrix
cases and 3,104 signed-zone RRSIG proof roots covering 32,840 cSHAKE128 calls
matched Python and generic-C implementations with 0 mismatches. Concurrency
tests with instrumentation enabled ran 137,600 direct ctypes calls across
threads plus 5,280 wrapper calls per run with 0 output or counter errors;
per-call and atomic totals matched exactly. With instrumentation compiled out,
per-call counts remained exact and aggregate accessors returned 0.

Permutation accounting: at 256 RRsets, generic C cSHAKE runs 10,294 `keccak_f`
permutations per verification and the prefix-cached path runs 5,156, saving
5,138 per-call permutations; at 512 RRsets 22,582 becomes 11,300, saving
11,282. The two label states cost 2 setup permutations per process.

Medians of five alternating recorded repeats after one warm-up per mode:

| RRsets | Variant | Mode | Verify wall s | cSHAKE128 s |
|---:|---|---|---:|---:|
| 256 | alg19-full | Python | 11.3609 | 10.4206 |
| 256 | alg19-full | C generic | 1.0199 | 0.0886 |
| 256 | alg19-full | C prefix-cached | 1.0117 | 0.0654 |
| 256 | alg19-dedup | Python | 10.8077 | 10.3494 |
| 256 | alg19-dedup | C generic | 0.4954 | 0.0886 |
| 256 | alg19-dedup | C prefix-cached | 0.4726 | 0.0639 |
| 512 | alg19-full | Python | 24.5311 | 22.7772 |
| 512 | alg19-full | C generic | 1.9044 | 0.1886 |
| 512 | alg19-full | C prefix-cached | 1.8304 | 0.1386 |
| 512 | alg19-dedup | Python | 23.6381 | 22.8777 |
| 512 | alg19-dedup | C generic | 0.8713 | 0.1850 |
| 512 | alg19-dedup | C prefix-cached | 0.8164 | 0.1379 |

Direct real-proof call streams (both zones per suite) measured 0.10211 s
generic vs 0.05354 s prefix-cached at 256 RRsets, and 0.22102 s vs 0.11791 s
at 512. The compiled shared library is not archived; C source, patches,
scripts, summary and raw records are in
`evidence/alg18-19-cshake-c-v2-20261220/` (v1 in
`evidence/alg18-19-cshake-c-20261220/`).

## 0.4.2 parsing profile and integrated native backend

The 0.4.1 profile on the same 256/512 zones with the C prefix helper found
zone parsing was 0.2720 s of 0.8497 s (32%) at 512 dedup and 1.2558 s of
1.8888 s (66%) at 512 full; tokenization was 48% of dedup parse (137.6 ms)
and 86% of full parse (1,094.8 ms), owner canonicalization was 50.9 ms, and
RRSIG timestamp/field parsing was 55.7 ms. Assay also encoded RDATA twice per
RR (2,068 `rdata_wire` calls for 1,032 signed messages) and parsed 2,064
signed ladders for three distinct tails in the full zone.

0.4.2 integrates the measured prototype changes: canonical RDATA wire cache
and one-pass RRset ordering, per-process name/type/predicate caches with
Zone-Codecs fallback, tokenizer regex fast path for escape-free lines, a
14-digit timestamp constructor with `strptime` fallback, single `strip` and
list membership for parentheses, and raw-tail SHA-256 lookup before
signed-ladder decode (new `ladder_decode_skipped_cached` counter). The
native cSHAKE128 backend is selectable with `--hash-backend python|native|auto`
and loads `libmtlcshake.so` from `MTL_CSHAKE_LIB` or next to the toolkit.

Medians of five alternating repeats after one warm-up on the local R710 with
`--hash-backend native` on both baseline and 0.4.2:

| RRsets | Variant | 0.4.1 wall s | 0.4.2 wall s | 0.4.1 parse s | 0.4.2 parse s | 0.4.2 `proof_root` s |
|---:|---|---:|---:|---:|---:|---:|
| 256 | alg 19 dedup | 0.4858 | 0.3385 | 0.1378 | 0.0241 | 0.0780 |
| 256 | alg 19 full | 1.0275 | 0.3797 | 0.6335 | 0.0469 | 0.0777 |
| 512 | alg 19 dedup | 0.8497 | 0.5391 | 0.2720 | 0.0482 | 0.1657 |
| 512 | alg 19 full | 1.8888 | 0.6208 | 1.2558 | 0.0914 | 0.1682 |

At 512 full, signed-ladder parses drop from 2,064 to 3
(`ladder_decode_skipped_cached` 2,061); at 512 dedup and full, cSHAKE calls
stay 11,282 and per-call `keccak_f` 11,300 (plus 2 prefix setup). Full
per-stage prototype progression, raw summaries/records and differential logs
are in `evidence/alg18-19-parse-perf-20261221/`. Native Merkle batch proof
processing and parallel verification are not integrated; `proof_root` remains
the largest component after parsing.

## Patched BIND `dnssec-verify` on Love

Patched BIND 9.21.30-dev `/opt/bind-9.21/bin/dnssec-verify -o bench.mtl.test.`
on Love (2 vCPU KVM), warm page cache, on the same signed bench zones: 6
repeats for 1 to 256 RRsets and 3 for 512. All 108 timed runs returned zero and
printed `Zone fully signed`; the dedup zone with 517 condensed signatures was
accepted as `MTLMLDSA44`. Medians in seconds:

| RRsets | Alg 13 control | Alg 18 | Alg 19 full | Alg 19 dedup |
|---:|---:|---:|---:|---:|
| 1 | 0.0556 | 0.0558 | 0.0560 | 0.0554 |
| 16 | 0.0531 | 0.0627 | 0.0651 | 0.0564 |
| 64 | 0.0623 | 0.0936 | 0.0976 | 0.0770 |
| 256 | 0.0934 | 0.2016 | 0.2484 | 0.1564 |
| 512 | 0.1464 | 0.3701 | 0.4848 | 0.2846 |

`named-checkzone` medians at 256 RRsets: alg 18 0.1423 s, alg 19 full
0.1510 s, alg 19 dedup 0.0554 s. Stock local BIND 9.20.30 rejects algorithms
18 and 19 with `No self-signed KSK DNSKEY found`; the alg 13 control passes.
These are offline whole-zone verification timings, not live query-path
validation or resolver throughput.

## Live DNS wire observations

Live read-only queries on 2026-12-20, six public zones, 125 configurations and
20 repeats per configuration (2,500 repeat queries in the first window,
07:54 to 08:00 UTC; confirmation window 19:54 to 19:55 love time). Wire sizes
are `dig +dnssec` MSG SIZE byte counts at the authoritative primary; all 18 and
19 query families returned UDP `TC=1` at EDNS 1232, with full answers over TCP.

| Zone | Algs | A B | DNSKEY B | NXDOMAIN B | A RRSIG B | CF AD | Google AD | Quad9 AD |
|---|---|---:|---:|---:|---|---:|---:|---:|
| thirteen.postquantum.love | 13 | 191 | 335 | 431 | 64 | 20/20 | 20/20 | 20/20 |
| eighteen.postquantum.love | 18 | 2,547 | 5,187 | 5,143 | 2,420 | 20/20 | 0/20 | 0/20 |
| nineteen.postquantum.love | 19 | 2,743 | 5,335 | 5,535 | 2,616 | 0/20 | 0/20 | 0/20 |
| draft07.postquantum.love | 19 | 2,821 | 5,333 | 8,515 | 2,696 | 0/20 | 0/20 | 0/20 |
| quantum-pentagon.postquantum.love | 13+17+18+19+23 | 5,712 | 11,360 | 17,189 | 2,420 + 2,697 + 3x64 | 20/20 | 20/20 | 20/20 |
| 9teen-bind.outbackup.love | 13+19 | 2,928 | 5,616 | 8,822 | 64 + 2,680 | 20/20 | 20/20 | 20/20 |

Cloudflare returned EDE 1 on nineteen and draft07 (adding 66 B and 65 B to the
wire size). Quad9 NXDOMAIN repeats included EDE 29 cache variants: eighteen
3/20 AD and nineteen 4/20 AD on cached replies. NS-Global NXDOMAIN wire sizes
differed from the primary by +14 to +53 B with identical RRSIG counts and
payloads. The live `9teen-bind.outbackup.love` zone serial 2026122004 carries
35 full algorithm 19 RRSIGs with flags `0x0000` and no condensed-only
signatures. No authoritative query-count logs were found, so query totals are
not claimed. The fresh confirmation window matched all six SOA serials and TCP
wire sizes; Quad9 eighteen and nineteen NXDOMAIN replies showed AD=0 in 5/5
repeats in the confirmation window.

## Theoretical payload model

For one perfect-binary node set with `N` RRsets (`N` a power of two), one
ladder and one rung:

- algorithm 18: `N × 2420` bytes;
- algorithm 19 condensed signature: `76 + 16 × log2(N)` bytes;
- algorithm 19 full signature: condensed + `2492`-byte ladder body/signature;
- algorithm 19 deduplicated: one full signature plus `N − 1` condensed
  signatures.

| RRsets in one node set | Alg 18 ML-DSA | Alg 19 full | Alg 19 deduplicated |
|---:|---:|---:|---:|
| 64 | 151.25 KiB | 166.50 KiB | 13.18 KiB |
| 4096 | 9680.00 KiB | 11040.00 KiB | 1074.43 KiB |

The model excludes DNSKEY, RRSIG and DNS headers, transport overhead and other
node sets. Deduplication assumes the full signature and all condensed
signatures are available together.

## Evidence

- First run (0.3.24): `evidence/alg18-19-mtl-measurements-20261220/`.
- Five combined instrumented sweeps and raw records:
  `evidence/alg18-19-mtl-sweeps-20261220/`.
- Counter/timer instrumentation, invariants and 256 accounting:
  `evidence/alg18-19-mtl-instrumentation-20261220/`.
- cSHAKE128 C diagnostic: `evidence/alg18-19-cshake-c-20261220/` (v1) and `evidence/alg18-19-cshake-c-v2-20261220/` (v2); native backend merged in 0.4.2 (`csrc/mtlcshake.c`).
- Parsing profile, prototypes and integrated 0.4.2 timings: `evidence/alg18-19-parse-perf-20261221/`.
- Extra EPYC-Milan host check: `evidence/alg18-19-milan-testing-20261221/`.
- Patched BIND `dnssec-verify` benchmark: `evidence/alg18-19-bind-verify-20261220/`.
- Live DNS wire and fresh confirmation:
  `evidence/alg18-19-live-wire-20261220/`.

## Ladder Longing research records

The draft-07 ladder-longing workload, placement, transfer-accounting and compaction experiments are preserved with publication tables and regression harnesses in [`experiments/ladder-longing/README.md`](../experiments/ladder-longing/README.md) and `fixtures/ladder-longing/`. Phase 11 review and Phase 12–13 results are in [`experiments/ladder-longing/PHASE-11-13.md`](../experiments/ladder-longing/PHASE-11-13.md) with derived tables in `experiments/ladder-longing/data/phase12-13/`. These are separate experimental records for draft-07 ladder layout and lifecycle research; they do not change Mint or Assay defaults. The offline checks run with `python3 tests/test-ladder-longing.py --toolkit .`, `python3 tools/check-ladder-maps.py` and `python3 experiments/ladder-longing/data/phase12-13/check.py`; the extended isolated reproduction runs with `python3 experiments/ladder-longing/run.py --extended`.

## Limits

- Toolkit timings are local single-host observations on R710; wall times
  include Python and OpenSSL process startup, and the component timer split at
  256 RRsets is measured with `time.perf_counter()` with a residual column for
  unmeasured work.
- The BIND benchmark is offline presentation-zone verification on Love, not
  recursive validation or query throughput.
- Live wire sizes are dated observations for 2026-12-20; latency is
  network-dependent and query counts were not logged.
- The cSHAKE128 C helper is optional source (`csrc/mtlcshake.c`) in 0.4.2;
  Python is the default reference path and the compiled shared library is not
  archived. Earlier diagnostic evidence remains labelled local diagnostic.
- Parser timings are presentation-zone observations; no binary wire-format
  zone parser is implemented.
