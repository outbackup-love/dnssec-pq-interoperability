# Live DNS wire observations, algorithms 18 and 19 — 2026-12-20

Read-only live observations from R710 on 2026-12-20 across six zones:
`thirteen.postquantum.love`, `eighteen.postquantum.love`,
`nineteen.postquantum.love`, `draft07.postquantum.love`,
`quantum-pentagon.postquantum.love` and `9teen-bind.outbackup.love`.
This directory contains DNS wire observations only; arrivals/access-log
content and redirect mapping are omitted.

## Windows

- First window: 2026-12-20T07:54:03Z to 2026-12-20T08:00:11Z
  (2026-12-20 19:54-20:00 love time, UTC+12). 125 measurement configurations
  x 20 repeats = 2,500 repeat queries, plus 125 UDP probes, 25 NS-Global
  collector parity queries and preflight NS/SOA/DS/TXT queries. All
  measurements returned a response; statuses were NOERROR for positive
  queries and NXDOMAIN for nx-dedup queries.
- Fresh confirmation window: 2026-12-20T09:54:48Z to
  2026-12-20T09:55:06Z (2026-12-20 21:54-21:55 love time). 5 TCP repeats and
  5 UDP-probe repeats per zone/query/resolver = 1,350 dig calls (750 TCP,
  600 UDP probes). All 750 TCP queries returned a response; 4 UDP probes
  timed out at 5 s.
- No authoritative or resolver query-count totals are claimed. The counts
  above are the measurement run's own issued queries; server query traffic is
  not inferred.

## Wire sizes and RRSIG payload bytes

Representative authoritative-primary wire sizes (bytes) from the first
window; full per-resolver table, NS-Global deltas and raw repeats are in
`summary.md` and `summary.json`. RRSIG raw bytes are base64-decoded
signature-field sizes.

| Zone | A | AAAA | DNSKEY | NXDOMAIN A | RRSIG raw bytes (alg:bytes) |
|---|---:|---:|---:|---:|---|
| `thirteen.postquantum.love` | 191 | 203 | 335 | 431 | 13:64 (NXDOMAIN 2x) |
| `eighteen.postquantum.love` | 2547 | 2559 | 5187 | 5143 | 18:2420 (NXDOMAIN 2x) |
| `nineteen.postquantum.love` | 2743 | 2755 | 5335 | 5535 | 19:2616 A/AAAA; 19:2568 DNSKEY; NXDOMAIN 2x2616 |
| `draft07.postquantum.love` | 2821 | 2833 | 5333 | 8515 | 19:2696 A/AAAA; 19:2568 DNSKEY; NXDOMAIN 3x2696 |
| `quantum-pentagon.postquantum.love` | 5712 | 5724 | 11360 | 17189 | 13/17/23:64, 18:2420, 19:2697 per RRSIG; DNSKEY 19:2569; NXDOMAIN 3x each alg set |
| `9teen-bind.outbackup.love` | 2928 | 2940 | 5616 | 8822 | 13:64 + 19:2680 A/AAAA/TXT; DNSKEY 13:64 + 19:2568; NXDOMAIN 3x both |

- At EDNS UDP size 1232, all algorithm 18/19 query families had UDP probes
  `TC=1` (probe sizes 53-120 B). The algorithm-13-only `thirteen` zone fit
  UDP for A/AAAA/DNSKEY/NXDOMAIN (`TC=0`, 191/203/335/431 B).
- NS-Global NXDOMAIN wire sizes were larger by 20 B on thirteen/eighteen/
  nineteen/draft07/9teen-bind and by 53 B on quantum-pentagon (`451`, `5163`,
  `5555`, `8559`, `17242`, `8836`); positive sizes matched primary.

## Public resolver AD and EDE observations (first window, 20 repeats each)

- Cloudflare: AD 20/20 on thirteen, eighteen, quantum-pentagon and
  9teen-bind; AD 0/20 on nineteen and draft07 with `EDE: 1 (Unsupported
  DNSKEY Algorithm)` on 20/20 (wire deltas +66 B and +65 B).
- Google: AD 20/20 on thirteen, quantum-pentagon and 9teen-bind; AD 0/20 on
  eighteen, nineteen and draft07.
- Quad9: AD 20/20 on thirteen, quantum-pentagon and 9teen-bind positives;
  AD 0/20 on eighteen, nineteen and draft07 positives. NXDOMAIN cached replies
  varied: eighteen 3/20 AD with EDE 29 plus 4/20 noAD EDE 29 and 13/20 plain
  5143 B; nineteen 4/20 AD with EDE 29 and 16/20 plain 5535 B; pentagon 9/20
  AD with EDE 29 and 11/20 AD plain 17189 B; 9teen-bind 1/20 AD with EDE 29
  and 19/20 AD plain 8822 B.
- Authoritative servers returned no AD.
- Fresh window confirmed Cloudflare EDE 1 on nineteen/draft07 (5/5 each
  query), Quad9 eighteen NXDOMAIN AD 0/5 (3 plain 5143, 2 EDE 29 5191),
  Quad9 nineteen NXDOMAIN plain 5535 AD 0/5, and occasional Quad9 EDE 29 on
  pentagon/9teen-bind NXDOMAIN (1/5 each).

## Fresh confirmation

Serials, TCP wire sizes, RRSIG payload bytes and UDP probe behaviour matched
the first window for all six zones:

- Serials: thirteen `2026121702`, eighteen `2026121702`, nineteen
  `2026121703`, draft07 `2026121702`, quantum-pentagon `2026121703`,
  9teen-bind `2026122004`.
- RRSIG raw payload bytes at authoritative primary matched: thirteen 13:64;
  eighteen 18:2420; nineteen 19:2616 A/AAAA/NX and 19:2568 DNSKEY; draft07
  19:2696 and 19:2568 DNSKEY; pentagon 13/17/23:64, 18:2420, 19:2697 and
  19:2569 DNSKEY; 9teen-bind 13:64 + 19:2680 and 19:2568 DNSKEY.
- Observed AD difference: Quad9 eighteen and nineteen NXDOMAIN replies were
  AD 0/5 in the fresh window; other resolver AD counts matched the earlier
  table.

See `fresh-dns-confirmation.md` and `fresh-dns-confirmation.json` for the
fresh window table and structured observations.

## Files

- `summary.md`, `summary.json`: full first-window report, latency raw
  repeats, wire sizes, RRSIG payload bytes and existing resolver-matrix notes.
- `fresh-dns-confirmation.md`, `fresh-dns-confirmation.json`: fresh DNS wire
  confirmation table and structured observations.
- `scripts/measure_live.py`, `scripts/reparse_raw.py`,
  `scripts/build_summary.py`: first-window measurement and summary scripts.
- `scripts/measure_dns_fresh.py`, `scripts/reparse_dns_fresh.py`: fresh DNS
  confirmation scripts.
