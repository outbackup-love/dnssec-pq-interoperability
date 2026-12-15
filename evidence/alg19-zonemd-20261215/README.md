# ZONEMD SHA-384 and SHA-512 on the public test zones — 2026-12-15

Added RFC 8976 ZONEMD to all 25 public `sk8scott.love` zones: SIMPLE scheme
(1), hash algorithms SHA-384 (1) and SHA-512 (2), both published at the apex.
The zones remain DNSSEC-signed as before; ZONEMD is an additional whole-zone
integrity record and its RRSIG is signed by the zone ZSK(s).

## Valid zones and rollover19

- `valkyrie/kenzie/alg19/sign-zone.sh` now signs all five weekly valid zones
  with `ldns-signzone -z simple:sha384 -z simple:sha512`, verifies with
  `ldns-verify-zone -ZZ`, runs the updated independent verifier and then runs
  `verify-zonemd.py --require-all`. Timer remains Sundays 04:07 +12.
- `rollover19.sk8scott.love` final S5 was re-signed with K2 KSK tag `22027`
  and Z1 ZSK tag `33421` at serial `2026121505`; parent DS2 tag `22027`
  unchanged; K1 tag `12597` retained for rollback.
- Updated alg-19 private key files were copied back to
  `valkyrie/credentials/` (weekly zones and `alg19-public-rollover/`).
- Live serials after the ZONEMD signing run: `quanta-classic` `2026121505`,
  `quantum-jewels` `2026121505`, `nineteen` `2026121507`, `eighteen`
  `2026121504`, `3teen-9teen` `2026121503`, `rollover19` `2026121505`.
- Backups on Kenzie: `/home/kenzie/alg19/backups-20261215-zonemd/` holds the
  previous scripts, verifier, signed and unsigned zones, fixture signed zones
  and private key state.

## Static fixtures

The independent Mint signer gained `--zonemd sha384|sha512` and faults
`bad-www-a` / `omit-www-a` so mutations happen before the digest is computed.
All 19 failure/policy and feature fixtures were regenerated with the same
keys, base time `20261215013315`, expiration `20270114013315` and DS values,
now with both ZONEMD records and valid ZONEMD RRSIGs. Evidence:
`evidence/alg19-public-fixtures-zonemd-20261215/`; live files deployed to
`/opt/alg19/zone/fixtures/`; NSD restarted.

MTL detail: RFC 8976 signs the zone first and updates ZONEMD afterwards.
The Mint signer signs ZONEMD in a second MTL node set, so draft-05 section
requires a distinct SID from the main ZSK node set; fixed before deployment.
Patched `ldns-signzone` handles the update internally.

## Independent verification

- `valkyrie/alg19-independent/verify-zonemd.py` implements RFC 8976 SIMPLE
  canonical wire ordering, exclusion of apex ZONEMD and its RRSIG, SHA-384
  and SHA-512 digests, serial/scheme/hash/length/duplicate checks.
- Validated against RFC 8976 Appendix A.1, A.2 and A.3 (`rfc8976-examples.txt`).
- All 25 live zones: 2 ZONEMD records each (`hash=1,2`), exactly 2 valid
  digests (`zonemd-verify.txt`); live authoritative and patched Unbound
  checks (`zonemd-checks.txt`); `ldns-verify-zone -ZZ` results
  (`ldns-verify.txt`); signer run (`sign-zone.out`); rollover19 re-sign
  (`rollover19-zonemd.out`); fixture build (`build-fixtures.out`).
- Patched Unbound returns `ad` for ZONEMD on all ten valid zones.

## Digest terminology

ZONEMD hash algorithm values are `1` = SHA-384 and `2` = SHA-512. DNSSEC DS
digest types are separate: `2` = SHA-256 (used by the current Porkbun DS
records) and `4` = SHA-384; `3` is GOST R 34.11-94 and is not used here.
