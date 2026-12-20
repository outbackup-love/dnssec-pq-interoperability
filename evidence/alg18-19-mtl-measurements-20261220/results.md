# Algorithm 18/19 MTL measurements

Generated 2026-12-20T07:15:44Z; OpenSSL OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025); evaluation time 20261220000000.

Zone template: `bench.mtl.test.` with N distinct A RRsets, algorithm-18 or algorithm-19 draft 07 Mint signing, dual ZONEMD. Local toolkit timings include Python/OpenSSL process startup; sizes are presentation-zone and RRSIG signature-field sizes, not DNS wire traffic.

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

## Theoretical payload model

| RRsets in one node set | Alg 18 ML-DSA | Alg 19 full | Alg 19 deduplicated |
|---:|---:|---:|---:|
| 64 | 151.25 KiB | 166.50 KiB | 13.18 KiB |
| 4096 | 9680.00 KiB | 11040.00 KiB | 1074.43 KiB |

Model: one perfect-binary node set, one ladder and one rung; excludes DNSKEY, RRSIG and DNS headers, transport overhead and other node sets. Deduplication assumes the full signature and all condensed signatures are available together.
