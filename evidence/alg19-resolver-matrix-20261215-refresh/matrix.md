# Public algorithm 18/19 resolver behaviour matrix

Captured 2026-12-15T10:12:42Z. Read-only dig queries (`+dnssec +tcp`).

| Zone | Query | Alg | Expected ub | auth | patched-unbound | cloudflare | google | quad9 | stock-bind | stock-unbound |
|---|---|---|---|---|---|---|---|---|---|---|
| quanta-classic.sk8scott.love | www.quanta-classic.sk8scott.love | 13+18+19 | secure | NOERROR sig:13+18+19 | NOERROR ad sig:13+18+19 | NOERROR ad sig:13+18+19 | NOERROR ad sig:13+18+19 | NOERROR ad sig:13+18+19 | NOERROR ad sig:13+18+19 | NOERROR ad sig:13+18+19 |
| quantum-jewels.sk8scott.love | www.quantum-jewels.sk8scott.love | 18+19 | secure | NOERROR sig:18+19 | NOERROR ad sig:18+19 | NOERROR ad sig:18+19 | NOERROR sig:18+19 | NOERROR sig:18+19 | NOERROR ad sig:18+19 | NOERROR sig:18+19 |
| nineteen.sk8scott.love | www.nineteen.sk8scott.love | 19 | secure | NOERROR sig:19 | NOERROR ad sig:19 | NOERROR sig:19 EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| eighteen.sk8scott.love | www.eighteen.sk8scott.love | 18 | secure | NOERROR sig:18 | NOERROR ad sig:18 | NOERROR ad sig:18 | NOERROR sig:18 | NOERROR sig:18 | NOERROR ad sig:18 | NOERROR sig:18 |
| 3teen-9teen.sk8scott.love | www.3teen-9teen.sk8scott.love | 13+19 | secure | NOERROR sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 |
| rollover19.sk8scott.love | www.rollover19.sk8scott.love | 19 | secure | NOERROR sig:19 | NOERROR ad sig:19 | NOERROR sig:19 EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| nsec3-18.sk8scott.love | www.nsec3-18.sk8scott.love | 18 | secure | NOERROR sig:18 | NOERROR ad sig:18 | NOERROR ad sig:18 | NOERROR sig:18 | NOERROR sig:18 | NOERROR ad sig:18 | NOERROR sig:18 |
| nsec3-19.sk8scott.love | www.nsec3-19.sk8scott.love | 19 | secure | NOERROR sig:19 | NOERROR ad sig:19 | NOERROR sig:19 EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| wildcard18.sk8scott.love | anything.wildcard18.sk8scott.love | 18 | secure | NOERROR sig:18 | NOERROR ad sig:18 | NOERROR ad sig:18 | NOERROR sig:18 | NOERROR sig:18 | NOERROR ad sig:18 | NOERROR sig:18 |
| wildcard19.sk8scott.love | anything.wildcard19.sk8scott.love | 19 | secure | NOERROR sig:19 | NOERROR ad sig:19 | NOERROR sig:19 EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| cccp19.sk8scott.love | www.cccp19.sk8scott.love | 19 | bogus | NOERROR sig:19 | SERVFAIL | NOERROR sig:19 EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| cccp18.sk8scott.love | www.cccp18.sk8scott.love | 18 | bogus | NOERROR sig:18 | SERVFAIL | SERVFAIL EDE:6 | NOERROR sig:18 | NOERROR sig:18 | SERVFAIL EDE:22 | NOERROR sig:18 |
| cccp13-19.sk8scott.love | www.cccp13-19.sk8scott.love | 13+19 | bogus | NOERROR sig:13+19 | SERVFAIL | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 | NOERROR ad sig:13+19 |
| expired18.sk8scott.love | expired18.sk8scott.love | 18 | bogus | NOERROR sig:18 | SERVFAIL | SERVFAIL EDE:7 | NOERROR sig:18 | NOERROR sig:18 | SERVFAIL EDE:7|22 | NOERROR sig:18 |
| expired19.sk8scott.love | expired19.sk8scott.love | 19 | bogus | NOERROR sig:19 | SERVFAIL | NOERROR EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| future18.sk8scott.love | future18.sk8scott.love | 18 | bogus | NOERROR sig:18 | SERVFAIL | SERVFAIL EDE:8 | NOERROR sig:18 | NOERROR sig:18 | SERVFAIL EDE:8|22 | NOERROR sig:18 |
| future19.sk8scott.love | future19.sk8scott.love | 19 | bogus | NOERROR sig:19 | SERVFAIL | NOERROR EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| bad-key18.sk8scott.love | www.bad-key18.sk8scott.love | 18 | bogus | NOERROR sig:18 | SERVFAIL | SERVFAIL EDE:6 | NOERROR sig:18 | NOERROR sig:18 | SERVFAIL EDE:22 | NOERROR sig:18 |
| bad-key19.sk8scott.love | www.bad-key19.sk8scott.love | 19 | bogus | NOERROR sig:19 | SERVFAIL | NOERROR sig:19 EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| bad-ds18.sk8scott.love | www.bad-ds18.sk8scott.love | 18 | bogus | NOERROR sig:18 | SERVFAIL | SERVFAIL EDE:6 | NOERROR sig:18 | NOERROR sig:18 | SERVFAIL EDE:9|22 | NOERROR sig:18 |
| bad-ds19.sk8scott.love | www.bad-ds19.sk8scott.love | 19 | bogus | NOERROR sig:19 | SERVFAIL | NOERROR sig:19 EDE:1 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 | NOERROR sig:19 |
| downgrade19.sk8scott.love | www.downgrade19.sk8scott.love | 13+19 | bogus | NOERROR sig:13 | SERVFAIL | NOERROR ad sig:13 | NOERROR ad sig:13 | NOERROR ad sig:13 | NOERROR ad sig:13 | NOERROR ad sig:13 |
| upgrade19.sk8scott.love | www.upgrade19.sk8scott.love | 13+19 | bogus | NOERROR sig:13+19 | SERVFAIL | SERVFAIL EDE:6 | SERVFAIL EDE:6 | SERVFAIL EDE:6 | SERVFAIL EDE:1|22 | SERVFAIL |
| downgrade-pq.sk8scott.love | www.downgrade-pq.sk8scott.love | 18+19 | bogus | NOERROR sig:18+19 | SERVFAIL | NOERROR ad sig:18+19 | NOERROR sig:18+19 | NOERROR sig:18+19 | NOERROR ad sig:18+19 | NOERROR sig:18+19 |
| reverse-pq.sk8scott.love | www.reverse-pq.sk8scott.love | 18+19 | bogus | NOERROR sig:18+19 | SERVFAIL | SERVFAIL EDE:6 | NOERROR sig:18+19 | NOERROR sig:18+19 | SERVFAIL EDE:1|22 | NOERROR sig:18+19 |

Resolver list:
- auth: @148.113.58.240 (lab host authoritative (patched NSD))
- patched-unbound: @<lab-validator> -p 5357 (lab host patched Unbound 1.21.0 (harden-algo-downgrade))
- cloudflare: @1.1.1.1 (Cloudflare 1.1.1.1)
- google: @8.8.8.8 (Google 8.8.8.8)
- quad9: @9.9.9.9 (Quad9 9.9.9.9)
- stock-bind: @127.0.0.1 -p 15390 (stock BIND 9.21.28 (local lab validator))
- stock-unbound: @127.0.0.1 -p 15391 (stock Unbound 1.21.0 (local lab validator))
