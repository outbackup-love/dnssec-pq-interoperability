# Algorithm 18/19 MTL measurements

Generated 2026-12-20T14:56:22Z; OpenSSL OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); evaluation time 20261220000000.
Warm-up rounds: 1; recorded repeats: 3 (512 RRsets: 3); seed 20261220.

Zone template: `bench.mtl.test.` with N distinct A RRsets, algorithm-18 or algorithm-19 draft 07 Mint signing, dual ZONEMD. Local toolkit timings include Python/OpenSSL process startup; sizes are presentation-zone and RRSIG signature-field sizes, not DNS wire traffic.

| Input RRsets | Variant | Runs | Sign s | RRSIGs | Full/condensed | Unique ladders | RRSIG payload KiB | Zone KiB | Verify s | Peak RSS KiB | ZONEMD s |
|---:|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|
| 16 | alg18 | 3 | 0.2855 | 40 | 40/0 | 0 | 94.53 | 135.96 | 0.4362 | 23296 | 0.1028 |
| 16 | alg19-full | 3 | 0.1512 | 40 | 40/0 | 3 | 105.34 | 150.33 | 0.2762 | 23168 | 0.1099 |
| 16 | alg19-dedup | 3 | 0.1497 | 40 | 3/37 | 3 | 12.99 | 27.18 | 0.2588 | 22912 | 0.0496 |
| 64 | alg18 | 3 | 0.8154 | 136 | 136/0 | 0 | 321.41 | 453.44 | 1.3265 | 23928 | 0.2604 |
| 64 | alg19-full | 3 | 0.3169 | 136 | 136/0 | 3 | 363.59 | 509.68 | 0.9916 | 24108 | 0.2894 |
| 64 | alg19-dedup | 3 | 0.3115 | 136 | 3/133 | 3 | 31.61 | 67.04 | 0.9028 | 23168 | 0.0739 |
| 256 | alg18 | 3 | 2.9328 | 520 | 520/0 | 0 | 1228.91 | 1723.53 | 4.8874 | 27036 | 0.903 |
| 256 | alg19-full | 3 | 0.9563 | 520 | 520/0 | 3 | 1408.59 | 1963.77 | 4.3024 | 27356 | 1.0091 |
| 256 | alg19-dedup | 3 | 0.9505 | 520 | 3/517 | 3 | 118.11 | 243.13 | 4.087 | 24168 | 0.1754 |

## Measured counters and component timers (medians)

| Input RRsets | Variant | ML-DSA sign | OpenSSL sign | ML-DSA verify | OpenSSL verify | cSHAKE128 | keccak_f | proof_root | cache hit/miss | candidates | verify proof s | verify cSHAKE s | ML-DSA s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| 16 | alg18 | 40 | 40 | 40 | 80 | - | - | - | -/- | - | - | - | 0.3559 |
| 16 | alg19-full | 3 | 3 | 3 | 6 | 210 | 438 | 40 | 77/3 | - | 0.1678 | 0.1675 | 0.0284 |
| 16 | alg19-dedup | 3 | 3 | 3 | 6 | 210 | 438 | 40 | 3/3 | 37 | 0.1673 | 0.1670 | 0.0272 |
| 64 | alg18 | 136 | 136 | 136 | 272 | - | - | - | -/- | - | - | - | 1.1964 |
| 64 | alg19-full | 3 | 3 | 3 | 6 | 1042 | 2102 | 136 | 269/3 | - | 0.8252 | 0.8240 | 0.0276 |
| 64 | alg19-dedup | 3 | 3 | 3 | 6 | 1042 | 2102 | 136 | 3/3 | 133 | 0.7948 | 0.7937 | 0.0281 |
| 256 | alg18 | 520 | 520 | 520 | 1040 | - | - | - | -/- | - | - | - | 4.5472 |
| 256 | alg19-full | 3 | 3 | 3 | 6 | 5138 | 10294 | 520 | 1037/3 | - | 3.9095 | 3.9034 | 0.0280 |
| 256 | alg19-dedup | 3 | 3 | 3 | 6 | 5138 | 10294 | 520 | 3/3 | 517 | 3.9118 | 3.9060 | 0.0271 |

## Theoretical payload model

| RRsets in one node set | Alg 18 ML-DSA | Alg 19 full | Alg 19 deduplicated |
|---:|---:|---:|---:|
| 64 | 151.25 KiB | 166.50 KiB | 13.18 KiB |
| 4096 | 9680.00 KiB | 11040.00 KiB | 1074.43 KiB |

Model: one perfect-binary node set, one ladder and one rung; excludes DNSKEY, RRSIG and DNS headers, transport overhead and other node sets. Deduplication assumes the full signature and all condensed signatures are available together.

