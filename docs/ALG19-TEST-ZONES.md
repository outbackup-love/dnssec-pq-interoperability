# Algorithm 19 test zones and naming — 2026-12-15

Public: <https://github.com/outbackup-love/dnssec-pq-interoperability>.

Owner naming decision:
- `quanta-classic.sk8scott.love` — triple 13+18+19 (the public triple zone).
- `nineteen.sk8scott.love` — valid 19-only zone (keeps the original alg-19
  KSK/ZSK; DS 13 and 18 removed).
- `quantum-jewels.sk8scott.love` — dual 18+19, no classical algorithm.
- `cccp19.sk8scott.love` — 19-only, deliberately broken `www A` RRSIG
  (legacy `cccp` retired 2026-12-15).
- `eighteen.sk8scott.love` — valid 18-only baseline (added 2026-12-15).
- `3teen-9teen.sk8scott.love` — valid 13+19 baseline (added 2026-12-15).

The zones are served by patched NSD on Kenzie port 53 (IPv4, IPv6, tailnet),
delegated through Porkbun to `ns-mtl.sk8scott.love.`, TTL 300. The valid
baselines are re-signed by the weekly `alg19-sign.timer`; `cccp19` is a static
fixture. No public announcement or external contact.

## Porkbun records

Existing `ns-mtl` A/AAAA unchanged. New records:

| owner | type | content | id |
|---|---|---|---|
| `quanta-classic` | NS | `ns-mtl.sk8scott.love.` | 611213166 |
| `quanta-classic` | DS | `1868 13 2 de990f6c8d9e283ba2b02092ceb46627cae166f08b495e0f0b0a7f25c50d467d` | 611213170 |
| `quanta-classic` | DS | `53106 18 2 845ea2cd9dc51eea41e6cf150cffa16d9b0d22e6f3a97e54c29bb873ea44e93a` | 611213174 |
| `quanta-classic` | DS | `35584 19 2 5914e986c3bd994c60cca8ef3a2b711d837797675e071b39bb2b4a30a0cd87d4` | 611213195 |
| `quantum-jewels` | NS | `ns-mtl.sk8scott.love.` | 611213221 |
| `quantum-jewels` | DS | `62773 18 2 8ad0ec48fe1bd78df05016e910f5bad6e9500f3a4e10406273399811955099ad` | 611213241 |
| `quantum-jewels` | DS | `45800 19 2 cb205cedb25c8202595c3619afed6a6a3b2d1c2c8077eb2def5121cb5f998375` | 611213254 |
| `cccp19` | NS | `ns-mtl.sk8scott.love.` | 611350305 |
| `cccp19` | DS | `61790 19 2 b8e94b16513e19fa64f7b30d22fa6c21f526fa520a71581834e1e5b45b181089` | 611350313 |

`nineteen`: DS 13 (id 611206744) and DS 18 (id 611206753) deleted
2026-12-14T14:46:53Z; DS 19 `52625 19 2 f88a93c427c7cdcd79430999ffbbc90d1f357c6c5ce0d201e57264e9043567a8`
(id 611206763) and NS `ns-mtl` remain. The zone file was switched to 19-only
after the 300 s TTL window.

Failure and policy fixtures added 2026-12-15: `cccp18`, `cccp13-19`,
`expired18`, `expired19`, `future18`, `future19`, `bad-key18`, `bad-key19`,
`bad-ds18`, `bad-ds19`, `downgrade19`, `upgrade19`, `downgrade-pq`,
`reverse-pq`. Later fixtures: `cccp19`, `nsec3-18`, `nsec3-19`, `wildcard18`,
`wildcard19`. Legacy `cccp` NS id `611213203` and DS id `611213216` were
deleted 2026-12-15 and its Kenzie zone/sign entry removed; details in
`evidence/alg19-cccp-cutover-20261215/`. Details, DS values and resolver checks:
`records/ALG19-FAILURE-ZONES-20261215.md`.

Baseline additions 2026-12-15 (Porkbun records created at TTL 300):

| owner | type | content | id |
|---|---|---|---|
| `eighteen` | NS | `ns-mtl.sk8scott.love.` | 611336221 |
| `eighteen` | DS | `8449 18 2 463b86af9ba968e2ef0a0e2c36013dcf7c4a422257fc68955893c1770344b444` | 611336224 |
| `3teen-9teen` | NS | `ns-mtl.sk8scott.love.` | 611336243 |
| `3teen-9teen` | DS | `22257 13 2 e787cba5a4ef8a8913e4631fe27b97c0eebb3e58494cf556be22291044b00994` | 611336253 |
| `3teen-9teen` | DS | `64905 19 2 4a2ecaaeef62c6bf2623aadc4e16fb4202e7c038bb019ab14a1ddab262c99534` | 611336271 |

Rollover baseline (2026-12-15, TTL 300):

| owner | type | content | id |
|---|---|---|---|
| `rollover19` | NS | `ns-mtl.sk8scott.love.` | 611414895 |
| `rollover19` | DS1 | `12597 19 2 67903d5479903f0ca0ba5ec4a610638c1ee5c81f8e687457b9196ec810b2e1ce` | 611414900 (deleted S4) |
| `rollover19` | DS2 | `22027 19 2 64eaf2b29b9aa30058db3f6614aa009e68c8375e89666115d1390d7626d26487` | 611418125 (added S2) |


## Keys

| zone | KSK / ZSK | new tags |
|---|---|---|
| `quanta-classic` | 13 / 13, 18 / 18, 19 / 19 | 1868/23741, 53106/46265, 35584/18670 |
| `nineteen` | 19 / 19 (existing) | 52625/46255 |
| `quantum-jewels` | 18 / 18, 19 / 19 | 62773/19288, 45800/23867 |
| `cccp19` | 19 / 19 | 61790/60756 |
| `rollover19` | 19 / 19 (K2 22027 active, K1 12597 retained; Z1 33421) | 22027/33421 |
| `eighteen` | 18 / 18 | 8449/31530 |
| `3teen-9teen` | 13 / 13, 19 / 19 | 22257/61585, 64905/38278 |

New private keys copied to `valkyrie/credentials/`.

## Behaviour observed

Public resolvers, `www.<zone>.sk8scott.love A +dnssec`:

| zone | 1.1.1.1 | 8.8.8.8 | 9.9.9.9 | Kenzie Unbound :5357 |
|---|---|---|---|---|
| `quanta-classic` | `ad`, RRSIG 13/18/19 | `ad`, RRSIG 13/18/19 | `ad`, RRSIG 13/18/19 | `ad`, log `MTL signature (19) - Full Signature Verification SUCCESS!` |
| `quantum-jewels` | `ad` (uses alg 18) | NOERROR, no `ad` (no alg 13/18/19 support) | NOERROR, no `ad` | `ad` (harden-algo-downgrade validates both 18 and 19), log 19 success |
| `nineteen` (19-only) | NOERROR, no `ad` | NOERROR, no `ad` | NOERROR, no `ad` | `ad`, log 19 success |
| `cccp19` | NOERROR, no `ad`; serves the bad A and RRSIG 19 | NOERROR, no `ad` | NOERROR, no `ad` | `www` **SERVFAIL** (log `MTL signature (19) - Full Signature Verification FAILED!`); apex A still `ad` |
| `rollover19` final S5 | NOERROR, no `ad` EDE 1 | NOERROR, no `ad` | NOERROR, no `ad` | `ad`; DNSKEY tags 22027/33421; DS2 22027 |
| `eighteen` | `ad`, RRSIG 18 | NOERROR, no `ad` (alg 18 unsupported) | NOERROR, no `ad` (alg 18 unsupported) | `ad`, log validation success |
| `3teen-9teen` | `ad`, RRSIG 13/19 | `ad`, RRSIG 13/19 | `ad`, RRSIG 13/19 | `ad`, log MTL 19 full verification success; validates both 13 and 19 |

Cloudflare DoH: `quanta-classic` and `quantum-jewels` return `AD:true`;
`nineteen`, `cccp19` and `rollover19` return `AD:false` with EDE(1)
"Unsupported DNSKEY Algorithm". Google DoH: `quanta-classic` `AD:true`,
`quantum-jewels` `AD:false`, `nineteen`, `cccp19` and `rollover19` `AD:false`.

The 8.8.8.8 and 9.9.9.9 results for `quantum-jewels` and `nineteen` are the
expected insecure result: those resolvers do not validate algorithms 18/19 or
19. Cloudflare 1.1.1.1 validates alg 18; it does not validate alg 19, so the
19-only zone is insecure there. Kenzie's patched Unbound validates 19 in all
three valid 19-bearing zones and rejects the corrupted RRSIG. Kenzie's
scheduled auto-update reboot at 15:00Z was followed by all four zones loading
and the same results.

Independent verifier (`verify-mtl19.py`):
- `quanta-classic`, `quantum-jewels`, `nineteen` — `PASS` (Merkle path and
  OpenSSL ML-DSA verification, DS digest match).
- `cccp19` — `FAIL`; apex A and DNSKEY verify, `www.cccp19` A gives
  `path=True mldsa=False` (`EVP_DigestVerify: provider signature failure`).
- `rollover19` final S5 — `PASS`; DNSKEY tags 22027/33421 and DS2 match. S1–S5 cycle: `evidence/alg19-rollover19-cycle-20261215/`.
- All alg-19 RRSIGs in all valid and broken zones start `0x01` (full).

## Tool finding and patch cleanup

`ldns-verify-zone` on the corrupted `cccp19` zone prints (same fault as the former `cccp`)
`ERROR (mtllib.c:mtllib_verify_signed_ladder:1104): OQS_SIG_verify - Failed!`
and still exits 0 with `Zone is verified and complete`. Cause: the ldns fork's
ladder cache matches SID/leaf span and ignores the signed-ladder bytes in the
RRSIG. Our independent verifier and Unbound reject the zone. Worth reporting
to the Verisign authors; do not rely on `ldns-verify-zone` alone for
broken-zone tests.

Patch audit (`ALG19-AUDIT.md`): removed the earlier `&& 0` shortcut in NSD
`packet.c` by deleting the fork's condensed/full conversion block, and removed
the `full_signature` boolean/dead condensed branch in ldns `dnssec_sign.c`.
NSD and ldns were rebuilt on Kenzie, deployed, and retested. The independent
verifier now checks every alg-19 and alg-18 RRSIG in the zone; negative tests
pass (all tampered zones FAIL).

## ZONEMD

All 25 public zones carry RFC 8976 ZONEMD with SIMPLE scheme, SHA-384
(hash 1) and SHA-512 (hash 2), signed by the zone ZSK(s). The five weekly
valid zones are signed with both digests by `sign-zone.sh`; `rollover19`
final was re-signed with both at serial `2026121505`; all 19 static fixtures
were regenerated with both and unchanged DS values. See
`records/ALG19-ZONEMD-20261215.md` and
`evidence/alg19-zonemd-20261215/`.

## Evidence

Evidence snapshots: `evidence/alg19-testzones-20261214/` (initial test-zone
behaviour), `evidence/alg19-audit-20261214/` (patch audit, direct cSHAKE
tests, all-RRSIG verification for 13/18/19, parent-chain verification from the
root trust anchor, and negative tests), and
`evidence/alg19-testzones-20261215-baseline/` (new `eighteen` and
`3teen-9teen` baselines), and `evidence/alg19-resolver-matrix-20261215-refresh/`
(25-zone matrix: 10 valid and 15 failure/policy zones at seven resolvers,
including stock BIND 9.21.28 and stock Unbound 1.21.0). See
`records/ALG19-AUDIT.md` and `records/ALG19-TEST-ZONE-PLAN-2026-12-15.md`.
