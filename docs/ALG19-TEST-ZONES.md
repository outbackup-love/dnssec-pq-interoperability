# Public algorithm 18/19 test zones and naming

Public test zones under `sk8scott.love`, served by patched NSD on Kenzie
port 53 (IPv4, IPv6, tailnet) and delegated through Porkbun to
`ns-mtl.sk8scott.love.` at TTL 300. Five valid baselines are re-signed
weekly by `alg19-sign.timer` (`sign-zone.sh`); `rollover19` is held out of
the weekly signer while rollover keys are active; `cccp19` and the other
failure/feature zones are static fixtures.

## Valid zones

| Zone | Algorithms | Role |
|---|---|---|
| `quanta-classic` | 13+18+19 | triple 13+18+19 baseline |
| `nineteen` | 19 | algorithm-19-only baseline (KSK/ZSK `52625`/`46255`) |
| `quantum-jewels` | 18+19 | dual post-quantum baseline |
| `eighteen` | 18 | algorithm-18-only baseline (KSK/ZSK `8449`/`31530`) |
| `3teen-9teen` | 13+19 | dual classical+post-quantum baseline (KSK/ZSK `22257`/`61585`, `64905`/`38278`) |
| `rollover19` | 19 | KSK rollover completed S0–S5; final K2 `22027`, Z1 `33421`; DS2 `22027` |

`rollover19` was held out of the weekly signer during the rollover cycle;
keys and cycle records are in `docs/ALG19-ROLLOVER19-PUBLIC.md` and
`evidence/alg19-rollover19-cycle-20261215/`.

## Failure and feature zones

`cccp19` (19-only corrupted `www` A RRSIG control), `cccp18`, `cccp13-19`,
`expired18/19`, `future18/19`, `bad-key18/19`, `bad-ds18/19`,
`downgrade19`, `upgrade19`, `downgrade-pq`, `reverse-pq`, `nsec3-18/19` and
`wildcard18/19`. Details and expected resolver results:
`docs/ALG19-FAILURE-ZONES-20261215.md`.

Legacy `cccp.sk8scott.love` was retired on 2026-12-15; `cccp19` is the
current broken control. Evidence: `evidence/alg19-cccp-cutover-20261215/`.

## ZONEMD

All 25 zones publish RFC 8976 ZONEMD SIMPLE SHA-384 (hash 1) and SHA-512
(hash 2), signed by the zone ZSK(s); see `docs/ALG19-ZONEMD-20261215.md`
and `evidence/alg19-zonemd-20261215/`.

## Resolver behaviour

`evidence/alg19-resolver-matrix-20261215-refresh/` (25 zones, seven
resolvers) is the current matrix. Summary:
- patched Unbound 1.21.0: `ad` on all 10 valid zones, `SERVFAIL` on all 15
  failure/policy zones.
- stock BIND 9.21.28 validates algorithms 13 and 18; stock Unbound 1.21.0
  validates algorithm 13.
- Cloudflare validates 13/18 and returns insecure/EDE 1 for 19-only zones.
- Google and Quad9 validate only the algorithm 13 path where present.
- `nineteen`, `rollover19`, `nsec3-19`, `wildcard19` are `ad` only at
  patched Unbound.

All valid zones, algorithm-18 zones and valid algorithm-13 paths pass the
Assay; `cccp19` fails at the corrupted `www` RRSIG. `ldns-verify-zone` has
a ladder-cache blind spot on some corrupted MTL signatures; see
`docs/ALG19-AUDIT.md`.

## Evidence

- `evidence/alg19-testzones-20261214/` — initial test-zone snapshot.
- `evidence/alg19-audit-20261214/` — cSHAKE/verifier/chain audit and
  negatives.
- `evidence/alg19-testzones-20261215-baseline/` — `eighteen` and
  `3teen-9teen` baseline capture.
- `evidence/alg19-public-fixtures-zonemd-20261215/` — 19 fixtures with
  ZONEMD.
- `evidence/alg19-zonemd-20261215/` — ZONEMD implementation/live checks.
- `evidence/alg19-resolver-matrix-20261215-refresh/` — current matrix.
