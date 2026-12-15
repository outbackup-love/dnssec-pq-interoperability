# Public resolver behaviour matrix refresh — 2026-12-15

Captured 2026-12-15T10:12:42Z by `valkyrie/alg19-independent/resolver-matrix.py`
with config `valkyrie/alg19-independent/public-matrix-config.json` and
resolver list `resolvers.json`. Read-only `dig +dnssec +tcp` queries against
25 public zones (10 valid, 15 failure or policy).

This replaces the first snapshot in `evidence/alg19-resolver-matrix-20261215/`
for current zone state: legacy `cccp` retired, `cccp19` added, plus
`rollover19` final S5, `nsec3-18/19` and `wildcard18/19`; stock BIND and stock
Unbound rows added.

Files:
- `matrix.md` — human-readable table
- `matrix.json` — full per-resolver results, RRSIG algorithms, EDE and raw head
- `public-matrix-config.json` — zone/query list used
- `resolvers.json` — resolver names, addresses, ports and descriptions

Resolvers queried:
- `auth` — 148.113.58.240 (Kenzie patched NSD)
- `patched-unbound` — 100.104.97.15 port 5357 (Kenzie patched Unbound 1.21.0,
  `harden-algo-downgrade: yes`)
- `cloudflare` — 1.1.1.1
- `google` — 8.8.8.8
- `quad9` — 9.9.9.9
- `stock-bind` — local BIND 9.21.28 stock build, IPv4-only, fresh cache
- `stock-unbound` — local Unbound 1.21.0 stock build, fresh cache

Stock validator versions:
- BIND 9.21.28 (Development Release), compiled 2026-11-06 with OpenSSL 3.5.3;
  startup reports DNSSEC algorithms RSASHA1 NSEC3RSASHA1 RSASHA256 RSASHA512
  ECDSAP256SHA256 ECDSAP384SHA384 ED25519 ED448 MLDSA44. It supports
  algorithm 18 (ML-DSA-44) and does not support algorithm 19.
- Unbound 1.21.0, stock source from nlnetlabs.nl, built with OpenSSL 3.5.3;
  validates algorithm 13 and does not validate algorithms 18 or 19.

Current observations:
- Patched Unbound returns `ad` on all ten valid zones, including `rollover19`
  (final S5), `nsec3-18/19` and `wildcard18/19`, and `SERVFAIL` on all fifteen
  failure or policy zones.
- Stock BIND validates algorithm 18 and 13 where a supported path exists:
  `ad` on `quanta-classic`, `quantum-jewels`, `eighteen`, `3teen-9teen`,
  `nsec3-18`, `wildcard18`, and through the valid algorithm 13 path on
  `cccp13-19`, `downgrade19` and `downgrade-pq`; no `ad` on algorithm 19-only
  zones (`nineteen`, `rollover19`, `nsec3-19`, `wildcard19`) or algorithm
  19-only faults. Algorithm 18 faults return `SERVFAIL` with EDE 22 alone or
  alongside EDE 7, 8, 9 or 1: `cccp18`, `expired18`, `future18`, `bad-key18`,
  `bad-ds18`, `upgrade19`, `reverse-pq`.
- Stock Unbound validates algorithm 13 only: `ad` on `quanta-classic`,
  `3teen-9teen`, `cccp13-19` and `downgrade19`; no `ad` on algorithm 18-only
  and 19-only zones and on faults outside a supported path; `upgrade19`
  returns `SERVFAIL`.
- Cloudflare validates algorithm 18 and 13: `ad` on `quanta-classic`,
  `quantum-jewels`, `eighteen`, `3teen-9teen`, `nsec3-18`, `wildcard18`,
  `cccp13-19`, `downgrade19` and `downgrade-pq`; algorithm 19-only zones
  return NOERROR without `ad` (EDE 1 on `nineteen`, `rollover19`, `nsec3-19`,
  `wildcard19`); algorithm 18 faults return `SERVFAIL` with EDE 6, 7 or 8,
  except `upgrade19` and `reverse-pq` EDE 6.
- Google and Quad9 do not validate algorithms 18 or 19. They return `ad` only
  where a valid algorithm 13 path exists (`quanta-classic`, `3teen-9teen`,
  `cccp13-19`, `downgrade19`), NOERROR without `ad` on zones with only 18/19
  paths or without a supported valid path, and `SERVFAIL` with EDE 6 on
  `upgrade19` (broken 13 path, 19 unsupported).
- All 25 zones are present in the matrix; `wildcard18/19` are queried at
  `anything.<zone>` to exercise the wildcard answer; the expired and future
  rows are queried at the apex.
