# Algorithm 19 test zones and naming — 2026-12-15

Owner naming decision:
- `quanta-classic.sk8scott.love` — triple 13+18+19 (the public triple zone).
- `nineteen.sk8scott.love` — valid 19-only zone (keeps the original alg-19
  KSK/ZSK; DS 13 and 18 removed).
- `quantum-jewels.sk8scott.love` — dual 18+19, no classical algorithm.
- `cccp.sk8scott.love` — 19-only, deliberately broken `www A` RRSIG (legacy
  name; migrate to `cccp19` later).
- `eighteen.sk8scott.love` — valid 18-only baseline (added 2026-12-15).
- `3teen-9teen.sk8scott.love` — valid 13+19 baseline (added 2026-12-15).

All six are served by patched NSD on Kenzie port 53 (IPv4, IPv6, tailnet),
delegated through Porkbun to `ns-mtl.sk8scott.love.`, TTL 300, and re-signed by
the weekly `alg19-sign.timer`. No public announcement or external contact.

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
| `cccp` | NS | `ns-mtl.sk8scott.love.` | 611213203 |
| `cccp` | DS | `8078 19 2 e50816ea5aff37e5c5eda13b6324851edc3ebb512e232788ae9e905be2b96bd4` | 611213216 |

`nineteen`: DS 13 (id 611206744) and DS 18 (id 611206753) deleted
2026-12-14T14:46:53Z; DS 19 `52625 19 2 f88a93c427c7cdcd79430999ffbbc90d1f357c6c5ce0d201e57264e9043567a8`
(id 611206763) and NS `ns-mtl` remain. The zone file was switched to 19-only
after the 300 s TTL window.

Baseline additions 2026-12-15 (Porkbun records created at TTL 300):

| owner | type | content | id |
|---|---|---|---|
| `eighteen` | NS | `ns-mtl.sk8scott.love.` | 611336221 |
| `eighteen` | DS | `8449 18 2 463b86af9ba968e2ef0a0e2c36013dcf7c4a422257fc68955893c1770344b444` | 611336224 |
| `3teen-9teen` | NS | `ns-mtl.sk8scott.love.` | 611336243 |
| `3teen-9teen` | DS | `22257 13 2 e787cba5a4ef8a8913e4631fe27b97c0eebb3e58494cf556be22291044b00994` | 611336253 |
| `3teen-9teen` | DS | `64905 19 2 4a2ecaaeef62c6bf2623aadc4e16fb4202e7c038bb019ab14a1ddab262c99534` | 611336271 |

## Keys

| zone | KSK / ZSK | new tags |
|---|---|---|
| `quanta-classic` | 13 / 13, 18 / 18, 19 / 19 | 1868/23741, 53106/46265, 35584/18670 |
| `nineteen` | 19 / 19 (existing) | 52625/46255 |
| `quantum-jewels` | 18 / 18, 19 / 19 | 62773/19288, 45800/23867 |
| `cccp` | 19 / 19 | 8078/53146 |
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
| `cccp` | NOERROR, no `ad`; serves the bad A and RRSIG 19 | NOERROR, no `ad` | NOERROR, no `ad` | `www` **SERVFAIL** (log `MTL signature (19) - Full Signature Verification FAILED!`); apex A still `ad` |
| `eighteen` | `ad`, RRSIG 18 | NOERROR, no `ad` (alg 18 unsupported) | NOERROR, no `ad` (alg 18 unsupported) | `ad`, log validation success |
| `3teen-9teen` | `ad`, RRSIG 13/19 | `ad`, RRSIG 13/19 | `ad`, RRSIG 13/19 | `ad`, log MTL 19 full verification success; validates both 13 and 19 |

Cloudflare DoH: `quanta-classic` and `quantum-jewels` return `AD:true`;
`nineteen` and `cccp` return `AD:false` with EDE(1) "Unsupported DNSKEY
Algorithm". Google DoH: `quanta-classic` `AD:true`, `quantum-jewels`
`AD:false`, `nineteen` and `cccp` `AD:false`.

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
- `cccp` — `FAIL`; apex A and DNSKEY verify, `www.cccp` A gives
  `path=True mldsa=False` (`EVP_DigestVerify: provider signature failure`).
- All alg-19 RRSIGs in all four zones start `0x01` (full).

## Tool finding and patch cleanup

`ldns-verify-zone` on the corrupted `cccp` zone prints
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

## Evidence

Evidence snapshots: `evidence/alg19-testzones-20261214/` (initial test-zone
behaviour), `evidence/alg19-audit-20261214/` (patch audit, direct cSHAKE
tests, all-RRSIG verification for 13/18/19, parent-chain verification from the
root trust anchor, and negative tests), and
`evidence/alg19-testzones-20261215-baseline/` (new `eighteen` and
`3teen-9teen` baselines). See `records/ALG19-AUDIT.md` and
`records/ALG19-TEST-ZONE-PLAN-2026-12-15.md`.
