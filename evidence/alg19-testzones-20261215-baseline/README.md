# Algorithm 18/19 baseline zones — 2026-12-15

Added public valid baselines on Kenzie:

- `eighteen.sk8scott.love` — algorithm 18 only.
- `3teen-9teen.sk8scott.love` — algorithms 13 and 19.

## Keys and DS

| zone | keys | DS at Porkbun |
|---|---|---|
| `eighteen` | 18 KSK 8449, ZSK 31530 | `8449 18 2 463b86af9ba968e2ef0a0e2c36013dcf7c4a422257fc68955893c1770344b444` |
| `3teen-9teen` | 13 KSK 22257, ZSK 61585; 19 KSK 64905, ZSK 38278 | `22257 13 2 e787cba5a4ef8a8913e4631fe27b97c0eebb3e58494cf556be22291044b00994`; `64905 19 2 4a2ecaaeef62c6bf2623aadc4e16fb4202e7c038bb019ab14a1ddab262c99534` |

Porkbun records: `porkbun-records.txt` (ids 611336221, 611336224,
611336243, 611336253, 611336271).

## Verification

- `verify-baseline.txt`: independent verifier PASS for `eighteen` (7 alg-18
  RRSIGs) and `3teen-9teen` (7 alg-13 + 7 alg-19 RRSIGs).
- `sign-baseline.out`: Kenzie `sign-zone.sh` re-signed all six zones; valid
  zones PASS and legacy `cccp` rejected as expected.
- `dns-public.txt`: `eighteen` returns `ad` at 1.1.1.1 and Kenzie Unbound;
  Google/Quad9 return no `ad` (no alg-18 support). `3teen-9teen` returns `ad`
  at 1.1.1.1, 8.8.8.8 and 9.9.9.9 through alg 13; Kenzie Unbound logs MTL 19
  full-signature success and validates both 13 and 19.
- `SHA256SUMS` covers zone files and evidence.

Backups on Kenzie: `/home/kenzie/alg19/backups-20261215-baseline/`.
