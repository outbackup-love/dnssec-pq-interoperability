# Public resolver behaviour matrix — 2026-12-15

Captured 2026-12-15T01:47:01Z by `valkyrie/alg19-independent/resolver-matrix.py`
with config `valkyrie/alg19-independent/public-matrix-config.json`.
Read-only `dig +dnssec +tcp` queries against 20 public zones.

Files:
- `matrix.md` — human-readable table
- `matrix.json` — full per-resolver results, RRSIG algorithms and EDE
- `public-matrix-config.json` — zone/query list used

Resolvers queried:
- `auth` — 148.113.58.240 (Kenzie authoritative)
- `patched-unbound` — 100.104.97.15 port 5357 (Kenzie patched Unbound,
  harden-algo-downgrade)
- `cloudflare` — 1.1.1.1
- `google` — 8.8.8.8
- `quad9` — 9.9.9.9

Current observations:
- All five valid baselines return `ad` at patched Unbound, Cloudflare,
  Google and Quad9 for queries with a supported algorithm path.
  - `nineteen` is `ad` at patched Unbound; Cloudflare returns EDE 1
    (unsupported DNSKEY algorithm); Google and Quad9 return NOERROR without
    `ad`.
  - `quantum-jewels` is `ad` at Cloudflare (algorithm 18 path); Google and
    Quad9 return NOERROR without `ad`.
- Patched Unbound rejects all 14 failure/policy zones (`SERVFAIL`) with
  `harden-algo-downgrade: yes`.
- Cloudflare:
  - `cccp13-19` and `downgrade19` return `ad` through the valid algorithm 13
    path; patched Unbound rejects them because the 19 path is absent/invalid.
  - `cccp18`, `bad-key18`, `bad-ds18`, `future18` and `upgrade19`,
    `reverse-pq` return `SERVFAIL` with EDE 6 (DNSSEC bogus).
  - `future18` returns EDE 8 (signature not yet valid) or EDE 6 depending on
    capture; current run shows EDE 8.
  - algorithm 19-only / 19-fault zones are treated as insecure by Cloudflare
    (no `ad`, EDE 1 or no error) because Cloudflare does not support 19.
- Google and Quad9 do not validate algorithms 18 or 19. They return `ad`
  where a valid algorithm 13 path exists (`quanta-classic`, `3teen-9teen`,
  `cccp13-19`, `downgrade19`) and NOERROR without `ad` on zones whose DS set
  has only 18/19 paths; `upgrade19` returns SERVFAIL with EDE 6 because the
  13 path is invalid and 19 is unsupported.
- Pending for the next rerun when the test-zone agent completes the set:
  `cccp19` migration target, `nsec3-18/19`, `wildcard18/19`, and stock
  BIND/stock Unbound rows where a clean lab validator can be added.
