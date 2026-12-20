# Algorithm 18 and 19 MTL measurements

Status: 2026-12-20, toolkit 0.3.25 (measurements recorded on 0.3.24 with the same script and fixtures). Measured with `tools/measure-mtl.py` on
the local lab host using OpenSSL 3.5.3. These are local toolkit measurements,
not DNS traffic measurements and not a BIND implementation benchmark.

## Method

The script generates `bench.mtl.test.` with 1, 16, 64 or 256 distinct A
RRsets, fixed public ML-DSA-44 test keys, dual ZONEMD (SHA-384 and SHA-512),
and signs three variants with Mint:

- algorithm 18 (`--algorithm 18`);
- algorithm 19 draft 07 full signatures (`--mtl-draft 07`);
- algorithm 19 draft 07 deduplicated fixture (`--mtl-draft 07 --mtl-dedup`).

Each signed zone is verified with `Assay --profile complete --require-algorithms
<N>`, and its ZONEMD with `ZonedUp --require-all`. Wall times include Python
and OpenSSL process startup. The ML-DSA operation model counts one signing
operation per algorithm-18 RRSIG and one per unique algorithm-19 signed ladder;
verification counts one ML-DSA verification per algorithm-18 RRSIG and one per
unique retained algorithm-19 ladder, with a Merkle proof check for every RRSIG.

Run:

```sh
python3 tools/measure-mtl.py --work-dir ./work/measure \
  --counts 1,16,64,256 \
  --out-json ./work/measure.json --out-md ./work/measure.md
```

## Measured results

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

For 256 input RRsets, algorithm 19 deduplication reduced the RRSIG payload from
1,408.59 KiB (full) to 118.11 KiB and the signed zone from 1,963.77 KiB to
243.13 KiB; algorithm 18 payload was 1,228.91 KiB. Mint signed algorithm 19
with three unique ladders (KSK, ZSK, ZONEMD), while algorithm 18 signed every
RRSIG separately. Assay spent the recorded local verification time on the
per-RRSIG Merkle proof path and OpenSSL process startup; these single-run
timings are not a claim about resolver throughput.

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

Raw measurements and Markdown tables: `evidence/alg18-19-mtl-measurements-20261220/`.
BIND implementation measurements remain separate; the BIND draft 07 evidence
is in `evidence/alg19-bind-upstream-20261220/`.
