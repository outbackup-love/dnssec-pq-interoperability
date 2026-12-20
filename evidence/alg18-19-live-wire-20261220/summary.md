# Live DNS wire and latency observations — algorithm 18 and 19 zones

Live observations made read-only from R710 on 2026-12-20 UTC (2026-12-20T07:54:03.605931Z to 2026-12-20T08:00:11.646779Z; love time UTC+12 19:54–20:00).
Wire byte counts are live observations for the stated date/time and dig flags. Latency is network-dependent and variable; every raw repeat is in `summary.json`, `live_measurements.json` and `live_repeats.jsonl`.

## Live status and authority

| Zone | SOA serial | Authoritative NS | Resolved IPv4 | Parent DS observed |
|---|---:|---|---|---|
| `thirteen.postquantum.love` | 2026121702 | ns.postquantum.love., ns-global.kjsl.com. | ns.postquantum.love 139.99.227.152; ns-global.kjsl.com 23.128.97.53 | 13:22290 |
| `eighteen.postquantum.love` | 2026121702 | ns-global.kjsl.com., ns.postquantum.love. | ns-global.kjsl.com 23.128.97.53; ns.postquantum.love 139.99.227.152 | 18:60411 |
| `nineteen.postquantum.love` | 2026121703 | ns-global.kjsl.com., ns.postquantum.love. | ns-global.kjsl.com 23.128.97.53; ns.postquantum.love 139.99.227.152 | 19:37990 |
| `draft07.postquantum.love` | 2026121702 | ns.postquantum.love., ns-global.kjsl.com. | ns.postquantum.love 139.99.227.152; ns-global.kjsl.com 23.128.97.53 | 19:60998 |
| `quantum-pentagon.postquantum.love` | 2026121703 | ns-global.kjsl.com., ns.postquantum.love. | ns-global.kjsl.com 23.128.97.53; ns.postquantum.love 139.99.227.152 | 17:20667, 18:26092, 13:26098, 23:32289, 19:43329 |
| `9teen-bind.outbackup.love` | 2026122004 | eminem.outbackup.love., ns-global.kjsl.com. | eminem.outbackup.love 103.100.37.56; ns-global.kjsl.com 23.128.97.53 | 13:35700 |

All NS queries via primary authoritative servers returned `aa`; NS names and serials matched at `ns.postquantum.love`/`eminem.outbackup.love` and `ns-global.kjsl.com` (`23.128.97.53`; collector `204.87.183.53` matched). NS AAAA records were resolved (Onesies `2402:1f00:8102:100::93f`, Love `2404:9400:5adc:6500::1`, NS-Global `2607:7c80:53::53`); R710 has no IPv6 route (`network unreachable`), so all measurements used IPv4.

## Wire sizes and RRSIG raw payload bytes

Query flags: `dig +dnssec +time=5 +tries=1 +bufsize=1232 +nocookie`, RD=1, UDP probe with `+notcp +ignore`, full-response repeats over TCP where the UDP probe had TC=1. 20 repeats per measurement. Wire sizes shown are the representative `MSG SIZE rcvd` (bytes). RRSIG raw bytes are base64-decoded signature-field sizes in answer+authority. Public columns show `wire / AD count` (`x/20`).

| Zone | Query | Auth primary wire | UDP probe | RRSIG raw bytes (alg:bytes) | NS-Global wire | Cloudflare wire / AD | Google wire / AD | Quad9 wire / AD |
|---|---|---:|---|---|---:|---|---|---|
| `thirteen.postquantum.love` | A | 191 | 191 noTC | 13:64 | 191 | 191 / 20/20 | 191 / 20/20 | 191 / 20/20 |
| `thirteen.postquantum.love` | AAAA | 203 | 203 noTC | 13:64 | 203 | 203 / 20/20 | 203 / 20/20 | 203 / 20/20 |
| `thirteen.postquantum.love` | DNSKEY | 335 | 335 noTC | 13:64 | 335 | 335 / 20/20 | 335 / 20/20 | 335 / 20/20 |
| `thirteen.postquantum.love` | NXDOMAIN A | 431 | 431 noTC | 13:64x2 | 451 | 431 / 20/20 | 431 / 20/20 | 431 / 20/20 |
| `eighteen.postquantum.love` | A | 2547 | 54 TC | 18:2420 | 2547 | 2547 / 20/20 | 2547 / 0/20 | 2547 / 0/20 |
| `eighteen.postquantum.love` | AAAA | 2559 | 54 TC | 18:2420 | 2559 | 2559 / 20/20 | 2559 / 0/20 | 2559 / 0/20 |
| `eighteen.postquantum.love` | DNSKEY | 5187 | 54 TC | 18:2420 | 5187 | 5187 / 20/20 | 5187 / 0/20 | 5187 / 0/20 |
| `eighteen.postquantum.love` | NXDOMAIN A | 5143 | 80 TC | 18:2420x2 | 5163 | 5143 / 20/20 | 5143 / 0/20 | 5143 / 3/20 |
| `nineteen.postquantum.love` | A | 2743 | 54 TC | 19:2616 | 2743 | 2809 / 0/20 | 2743 / 0/20 | 2743 / 0/20 |
| `nineteen.postquantum.love` | AAAA | 2755 | 54 TC | 19:2616 | 2755 | 2821 / 0/20 | 2755 / 0/20 | 2755 / 0/20 |
| `nineteen.postquantum.love` | DNSKEY | 5335 | 54 TC | 19:2568 | 5335 | 5401 / 0/20 | 5335 / 0/20 | 5335 / 0/20 |
| `nineteen.postquantum.love` | NXDOMAIN A | 5535 | 80 TC | 19:2616x2 | 5555 | 5601 / 0/20 | 5535 / 0/20 | 5535 / 4/20 |
| `draft07.postquantum.love` | A | 2821 | 53 TC | 19:2696 | 2821 | 2886 / 0/20 | 2821 / 0/20 | 2821 / 0/20 |
| `draft07.postquantum.love` | AAAA | 2833 | 53 TC | 19:2696 | 2833 | 2898 / 0/20 | 2833 / 0/20 | 2833 / 0/20 |
| `draft07.postquantum.love` | DNSKEY | 5333 | 53 TC | 19:2568 | 5333 | 5398 / 0/20 | 5333 / 0/20 | 5333 / 0/20 |
| `draft07.postquantum.love` | NXDOMAIN A | 8515 | 79 TC | 19:2696x3 | 8559 | 8580 / 0/20 | 8515 / 0/20 | 8515 / 0/20 |
| `quantum-pentagon.postquantum.love` | A | 5712 | 62 TC | 13:64, 17:64, 18:2420, 19:2697, 23:64 | 5712 | 5712 / 20/20 | 5712 / 20/20 | 5712 / 20/20 |
| `quantum-pentagon.postquantum.love` | AAAA | 5724 | 62 TC | 13:64, 17:64, 18:2420, 19:2697, 23:64 | 5724 | 5724 / 20/20 | 5724 / 20/20 | 5724 / 20/20 |
| `quantum-pentagon.postquantum.love` | DNSKEY | 11360 | 62 TC | 13:64, 17:64, 18:2420, 19:2569, 23:64 | 11360 | 11360 / 20/20 | 11360 / 20/20 | 11360 / 20/20 |
| `quantum-pentagon.postquantum.love` | NXDOMAIN A | 17189 | 88 TC | 13:64x3, 17:64x3, 18:2420x3, 19:2697x3, 23:64x3 | 17242 | 17189 / 20/20 | 17189 / 20/20 | 17189 / 20/20 |
| `9teen-bind.outbackup.love` | A | 2928 | 54 TC | 13:64, 19:2680 | 2928 | 2928 / 20/20 | 2928 / 20/20 | 2928 / 20/20 |
| `9teen-bind.outbackup.love` | AAAA | 2940 | 54 TC | 13:64, 19:2680 | 2940 | 2940 / 20/20 | 2940 / 20/20 | 2940 / 20/20 |
| `9teen-bind.outbackup.love` | TXT seal | 2996 | 59 TC | 13:64, 19:2680 | 2996 | 2996 / 20/20 | 2996 / 20/20 | 2996 / 20/20 |
| `9teen-bind.outbackup.love` | DNSKEY | 5616 | 54 TC | 13:64, 19:2568 | 5616 | 5616 / 20/20 | 5616 / 20/20 | 5616 / 20/20 |
| `9teen-bind.outbackup.love` | NXDOMAIN A | 8822 | 80 TC | 13:64x3, 19:2680x3 | 8836 | 8822 / 20/20 | 8822 / 20/20 | 8822 / 20/20 |

Notes on the table:

- All 18/19 query families had UDP probe `TC=1` at EDNS 1232 (probe sizes 53–120 B); the 13-only zone fit UDP for A/AAAA/DNSKEY/NXDOMAIN (191/203/335/431 B).
- Cloudflare responses for `nineteen.postquantum.love` (Cloudflare 2809 B; authoritative 2743 B; delta +66 B) and `draft07.postquantum.love` (Cloudflare 2886 B; authoritative 2821 B; delta +65 B) carried `EDE: 1 (Unsupported DNSKEY Algorithm)` on all 20/20 repeats and on the UDP probe; the EDE text adds 66/65 B. Cloudflare returned no AD on those alg19 zones.
- Quad9 `NXDOMAIN` repeats varied: `eighteen` 13×5143 B no EDE, 4×5191 B noAD + EDE 29 negative cache, 3×5191 B AD + EDE 29; `nineteen` 16×5535 B no AD, 4×5583 B AD + EDE 29; `quantum-pentagon` 11×17189 B AD, 9×17250 B AD + EDE 29 aggressive NSEC cache; `9teen-bind` 19×8822 B AD, 1×8883 B AD + EDE 29. EDE 29 adds 48 B (naming) or 61 B (synthesis).
- NS-Global `nx-dedup-measure-20261220` NXDOMAIN wire sizes (primary / NS-Global, same RRSIG counts and payload sizes): thirteen 431/451, eighteen 5143/5163, nineteen 5535/5555, draft07 8515/8559, pentagon 17189/17242, 9teen 8822/8836. Positive-query wire sizes matched primary at both NS-Global endpoints (23.128.97.53 and collector 204.87.183.53).
- Google returned RRSIG records in varying order on some mixed-alg/RRSIG responses (quantum-pentagon A/AAAA/DNSKEY and 9teen A/AAAA/TXT/DNSKEY); wire sizes were stable and RRSIG payload totals identical.
- All statuses: positive queries NOERROR, nx-dedup queries NXDOMAIN across all 125 measurements. No failed/timed-out measurement.

### RRSIG payload byte facts (live and snapshot)

| Zone | Live RRSIG payload bytes by query | Evidence signed snapshot |
|---|---|---|
| `thirteen.postquantum.love` | A/AAAA/DNSKEY/NXDOMAIN: 13=64 B (NXDOMAIN 2×64 B) | 9×64 B |
| `eighteen.postquantum.love` | A/AAAA/DNSKEY: 18=2420 B; NXDOMAIN authority 2×2420 B | 9×2420 B |
| `nineteen.postquantum.love` | A/AAAA: 19=2616 B; DNSKEY 19=2568 B; NXDOMAIN 2×2616 B | after-draft07 snapshot 8×2616 B, 1×2568 B |
| `draft07.postquantum.love` | A/AAAA: 19=2696 B; DNSKEY 19=2568 B; NXDOMAIN 3×2696 B | 8×2616 B, 1×2568 B (pre-live snapshot); live 2696 B reflects current signing |
| `quantum-pentagon.postquantum.love` | A/AAAA: 13/17/23=64 B each, 18=2420 B, 19=2697 B; DNSKEY 19=2569 B; NXDOMAIN 3×(same 5-alg set)=15 RRSIGs | 10 each alg 13/17/18/23; 19: 2×2569 B, 8×2617 B |
| `9teen-bind.outbackup.love` | A/AAAA/TXT: 13=64 B + 19=2680 B; DNSKEY 13=64 B + 19=2568 B; NXDOMAIN 3×(13=64+19=2680 B) | 35×13=64 B; 35×19: 32×2680, 1×2600, 2×2568 B |

Note: live `draft07` alg19 A/AAAA RRSIG payload is 2696 B, while the 2026-12-17 evidence snapshot had 2616 B; live nineteen A/AAAA is 2616 B and pentagon 19 is 2697 B. The evidence snapshot values are cited as captured; live values are the 2026-12-20 observation.

### AD flags at public resolvers (live, 20 repeats each)

| Zone | Cloudflare AD | Google AD | Quad9 AD |
|---|---:|---:|---:|
| `thirteen.postquantum.love` | 80/80 | 80/80 | 80/80 |
| `eighteen.postquantum.love` | 80/80 | 0/80 | 3/80 |
| `nineteen.postquantum.love` | 0/80 | 0/80 | 4/80 |
| `draft07.postquantum.love` | 0/80 | 0/80 | 0/80 |
| `quantum-pentagon.postquantum.love` | 80/80 | 80/80 | 80/80 |
| `9teen-bind.outbackup.love` | 100/100 | 100/100 | 100/100 |

Per-query detail: Cloudflare AD 20/20 on thirteen, eighteen, quantum-pentagon and 9teen-bind; 0/20 on nineteen and draft07 (EDE 1). Google AD 20/20 on thirteen, quantum-pentagon and 9teen-bind; 0/20 on eighteen, nineteen and draft07. Quad9 AD 20/20 on thirteen, quantum-pentagon and 9teen-bind for positive/TXT/DNSKEY queries; 0/20 on eighteen, nineteen and draft07 positives; Quad9 NXDOMAIN eighteen 3/20 AD and nineteen 4/20 AD on EDE 29 cached replies; Quad9 NXDOMAIN 9teen 20/20 AD. Authoritative servers returned no AD.

## Latency (network-dependent, variable)

All 20 repeats per measurement are recorded in `summary.json` and `live_measurements.json` (`latency_query_time_ms.raw`), with per-repeat timestamps and wall times in `live_repeats.jsonl`. Dig `Query time` is integer milliseconds. Public resolver samples are cache-hit samples; authoritative primary/secondary samples traverse the public IPv4 path from R710. Summary for the apex `A` query (ms, min/median/max):

| Zone | auth primary | auth NS-Global | Cloudflare | Google | Quad9 |
|---|---:|---:|---:|---:|---:|
| `thirteen.postquantum.love` | 14/16.0/28 | 182/189.5/197 | 3/5.5/13 | 16/19.0/48 | 3/4.0/13 |
| `eighteen.postquantum.love` | 16/18.0/29 | 183/191.0/208 | 4/7.5/26 | 17/20.0/68 | 4/7.5/83 |
| `nineteen.postquantum.love` | 16/17.0/22 | 183/187.0/204 | 4/9.0/79 | 16/21.0/62 | 4/6.0/118 |
| `draft07.postquantum.love` | 15/18.0/26 | 184/191.0/206 | 4/10.5/81 | 17/19.5/76 | 4/7.0/91 |
| `quantum-pentagon.postquantum.love` | 16/18.5/38 | 184/190.5/215 | 5/11.0/22 | 18/23.0/60 | 5/7.0/84 |
| `9teen-bind.outbackup.love` | 112/114.0/126 | 184/193.0/222 | 4/9.0/40 | 17/20.0/53 | 4/6.0/1116 |

Observed latency outliers in individual repeats (present in raw arrays): Cloudflare nineteen AAAA 900 ms, Cloudflare 9teen DNSKEY 923 ms, Quad9 9teen A 1116 ms, Quad9 9teen TXT 1803 ms; most samples were 3–40 ms at anycast resolvers and 112–126 ms at Love primary (9teen-bind) or 15–38 ms at Onesies primary.

## `9teen-bind.outbackup.love` evidence and live checks

- Live serial `2026122004`; authoritative `eminem.outbackup.love` `103.100.37.56` and `ns-global.kjsl.com` `23.128.97.53`; parent DS13 `35700 13 2` only (DS19 refused by parent API per evidence README).
- Live wire: A 2928 B (RRSIG 13=64 + 19=2680), AAAA 2940 B (64+2680), seal TXT 2996 B (64+2680), DNSKEY 5616 B (64+2568), NXDOMAIN 8822 B primary / 8836 B NS-Global (6 RRSIGs: 3×64 + 3×2680). Public Cloudflare/Google/Quad9 returned AD 20/20 on all five query types; all returned both RRSIG algorithms.
- Evidence signed zone `alg19-bind-live-20261220/9teen-bind-2026122004.signed` is 143,855 B (unsigned 1,426 B), 113 records, 70 RRSIGs: 35 alg13 (64 B each) and 35 alg19 (32×2680 B, 1×2600 B, 2×2568 B). All alg19 signatures carry Flags `0x0000` and full signature lengths. No condensed-only RRSIGs (76–108 B) are present; the dedup fixture `alg19-draft07-ldns-20261217/dedup-zone.signed` contains condensed 76/92/108 B entries. The live zone uses full, non-deduplicated signatures.
- BIND journal excerpt `outbox/bind-alg19-draft07-upstream-20261219/evidence/alg19-bind-live-20261219/live-config.txt` (JOURNAL section) records AXFR from `204.87.183.53` for serial `2026121902`: two transfers at Dec 19 20:24:53 and 20:26:07, each `2 messages, 43 records, 39152 bytes, 0.001 secs`. The excerpt labels these AXFR (not IXFR). No AXFR/IXFR journal excerpt for serial 2026122004 was found.
- Query traffic: no authoritative query-count logs found in the evidence reviewed; the journal records AXFR events only (2 transfers, 43 records, 39,152 bytes each). No query counts inferred. This measurement run itself sent 125 measurement configs × 20 repeats = 2,500 repeat queries, 125 UDP probes, 25 collector parity queries and preflight NS/SOA/DS/TXT queries.

## Existing resolver-validation matrix evidence

- `alg19-resolver-matrix-20261215-refresh` (2026-12-15T10:12:42Z, `matrix.md`/`matrix.json`):
  - Valid 18-only zones (`eighteen`, `nsec3-18`, `wildcard18`): Cloudflare AD, Google noAD, Quad9 noAD, stock BIND 9.21.28 AD, stock Unbound 1.21.0 noAD, patched Unbound AD.
  - Valid 19-only zones (`nineteen`, `rollover19`, `nsec3-19`, `wildcard19`): Cloudflare noAD (EDE 1 unsupported), Google noAD, Quad9 noAD, stock BIND noAD, stock Unbound noAD, patched Unbound AD.
  - Valid 13+18+19 (`quanta-classic`) and 13+19 (`3teen-9teen`): all six resolvers returned AD through the algorithm-13 path.
  - Valid 18+19 (`quantum-jewels`): Cloudflare AD, Google noAD, Quad9 noAD, stock BIND AD, stock Unbound noAD, patched Unbound AD.
  - Fault zones: Cloudflare/stock BIND/patched Unbound SERVFAIL for invalid/expired/future/bad-key/bad-ds algorithm-18 zones; Google/Quad9/stock Unbound returned NOERROR noAD (algorithm 18 outside their validated chain). For algorithm-19 faults, patched Unbound SERVFAIL; Cloudflare/Google/Quad9/stock BIND/stock Unbound returned NOERROR noAD (Cloudflare EDE 1). Policy `upgrade19` SERVFAIL at all inspected resolvers; `downgrade19` accepted with AD via 13 path by public resolvers and stock BIND/Unbound; patched Unbound SERVFAIL on all four policy zones.
- `postquantum-love-20261216` (`matrix.md`/`matrix.json`, `delv.txt`): Cloudflare AD for 13,14,15,18 and mixed zones with supported path; Google AD for 13,14,15 and mixed with 13; Quad9 AD for 13,14,15,16 and mixed with supported path; patched Unbound AD all ten; `delv @1.1.1.1` fully validated 13,14,15,16 and unsigned answer for eighteen/nineteen.
- `quantum-pentagon-20261216/resolver-ad.txt`: Cloudflare, Google, Quad9 and lab-host patched Unbound all NOERROR AD with five RRSIGs 13,17,18,19,23; authoritative noAD.
- `alg19-draft07-zone-20261217/resolver-matrix.txt` and `alg19-draft07-cutover-20261217/after-resolver-matrix.txt`: Cloudflare/Google/Quad9 NOERROR without AD with algorithm-19 RRSIG present; draft-05 patched Unbound SERVFAIL; draft-07 patched Unbound NOERROR AD.
- `alg19-bind-live-20261219/public-validation.txt` (2026-12-19): Cloudflare and Google AD 3/3 for A, AAAA, www A, mint TXT and NXDOMAIN; patched Unbound 3/3 AD; Quad9 mixed during DS cache rollout (A 1/3 AD, AAAA 1/3, www A 2/3, mint TXT 3/3, NXDOMAIN 3/3; follow-up A 2/4 AD on 9.9.9.9 and 1/4 AD on 149.112.112.112); all answers returned RRSIG 13 and 19. `alg19-bind-live-20261220/propagation-summary-20261220.md` records Cloudflare, Google and Quad9 AD for serial 2026122004.
- Live observation today adds: Cloudflare AD on eighteen (20/20) and noAD+EDE1 on nineteen/draft07; Google/Quad9 noAD on eighteen/nineteen/draft07; all three public resolvers AD on thirteen, pentagon and 9teen-bind.

## Files

- `summary.md`, `summary.json` — this summary and structured summary with full latency raw repeats.
- `live_measurements.json` — full parsed measurements incl. every repeat and RRSIG details.
- `live_repeats.jsonl` — one JSON record per repeat (2,500 lines).
- `raw/dig-<zone>.log` — raw dig outputs for probes, repeats and parity queries (~18 MB).
- `preflight.txt`, `preflight.json` — NS/A/AAAA/SOA/DS/TXT preflight raw and parsed.
- `evidence_summary.json` — structured existing-evidence summary.
- `measure_live.py`, `reparse_raw.py`, `build_summary.py` — measurement and summary scripts.
