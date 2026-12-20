# Fresh DNSSEC wire confirmation — 2026-12-20

Run 2026-12-20 21:54:48–21:55:06 love (2026-12-20T09:54:48Z–09:55:06Z). Five TCP repeats plus five UDP-probe repeats per zone/query/resolver (`dig +dnssec +time=5 +tries=1 +bufsize=1232 +nocookie`, UDP probe adds `+notcp +ignore`). 1,350 dig calls total (750 TCP, 600 UDP probes). All 750 TCP queries returned a response; 4 UDP probes timed out at 5 s (1 Cloudflare thirteen AAAA, 1 NS-Global pentagon NXDOMAIN, 1 Quad9 pentagon A, 1 Quad9 draft07 A).

Solvers: `auth_primary` = 139.99.227.152 for thirteen/eighteen/nineteen/draft07/quantum-pentagon, 103.100.37.56 for 9teen-bind; `ns_global` = 23.128.97.53; Cloudflare = 1.1.1.1; Google = 8.8.8.8; Quad9 = 9.9.9.9.

| Zone | SOA serial (all resolvers) | A wire primary / CF / G / Q9 | AAAA | DNSKEY | NXDOMAIN A | AD counts out of 5 (A, AAAA, DNSKEY, NX) at CF / G / Q9 |
|---|---:|---|---|---|---|---|
| `thirteen.postquantum.love` | 2026121702 (match) | 191 / 191 / 191 / 191 | 203 | 335 | 431 (NS-Global 451) | CF 5,5,5,5 / G 5,5,5,5 / Q9 5,5,5,5 |
| `eighteen.postquantum.love` | 2026121702 (match) | 2547 / 2547 / 2547 / 2547 | 2559 | 5187 | 5143 (NS-Global 5163; Q9 5143x3,5191x2) | CF 5,5,5,5 / G 0,0,0,0 / Q9 0,0,0,0 (EDE 29 x2) |
| `nineteen.postquantum.love` | 2026121703 (match) | 2743 / 2809 / 2743 / 2743 | 2755 (CF 2821) | 5335 (CF 5401) | 5535 (NS-Global 5555; CF 5601) | CF 0,0,0,0 (EDE 1 x5 each) / G 0,0,0,0 / Q9 0,0,0,0 |
| `draft07.postquantum.love` | 2026121702 (match) | 2821 / 2886 / 2821 / 2821 | 2833 (CF 2898) | 5333 (CF 5398) | 8515 (NS-Global 8559; CF 8580) | CF 0,0,0,0 (EDE 1 x5 each) / G 0,0,0,0 / Q9 0,0,0,0 |
| `quantum-pentagon.postquantum.love` | 2026121703 (match) | 5712 / 5712 / 5712 / 5712 | 5724 | 11360 | 17189 (NS-Global 17242; Q9 17189x4,17250x1) | CF 5,5,5,5 / G 5,5,5,5 / Q9 5,5,5,5 (NX 1 EDE 29) |
| `9teen-bind.outbackup.love` | 2026122004 (match) | 2928 / 2928 / 2928 / 2928 | 2940 | 5616 | 8822 (NS-Global 8836) | CF 5,5,5,5 / G 5,5,5,5 / Q9 5,5,5,5 |

Comparisons with earlier 2026-12-20 07:54:03Z–08:00:11Z run (`../live/`):

- SOA serials: identical for all six zones.
- TCP wire sizes: identical for every zone/query/resolver entry in the earlier table. UDP probes: observed probe sizes match the earlier probe sizes where comparable; `TC=1` on eighteen, nineteen, draft07, quantum-pentagon, 9teen-bind (all probes); thirteen probes had `TC=0`. Cloudflare nineteen/draft07 carried EDE 1 on 5/5 repeats for A/AAAA/DNSKEY/NXDOMAIN; Quad9 pentagon/9teen NXDOMAIN carried EDE 29 occasionally (1/5 each).
- RRSIG raw signature payload bytes at authoritative primary are identical to earlier values: thirteen 13:64; eighteen 18:2420; nineteen 19:2616 (A/AAAA/NX) and 19:2568 (DNSKEY); draft07 19:2696 and 19:2568 (DNSKEY); pentagon 13/17/23:64, 18:2420, 19:2697 (A/AAAA/NX) and 19:2569 (DNSKEY); 9teen-bind 13:64 + 19:2680 (A/AAAA/NX) and 19:2568 (DNSKEY).
- AD behavior difference observed: Quad9 eighteen NXDOMAIN replies 5/5 had AD=0 (3 plain 5143, 2 EDE 29 5191; earlier run had 3/20 AD on EDE29); Quad9 nineteen NXDOMAIN 5/5 were plain 5535 AD=0 (earlier 4/20 AD). Other resolver AD counts match the earlier table.
