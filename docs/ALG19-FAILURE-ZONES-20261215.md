# Algorithm 18/19 failure and policy zones — 2026-12-15

Public direct children under `sk8scott.love`, signed with the independent
signer `valkyrie/alg19-independent/sign-mtl19.py`, served by patched NSD on
Kenzie from `/opt/alg19/zone/fixtures/`. Static fixtures; not in the weekly
valid-zone `sign-zone.sh` run.

Manifest, signed zones, DS files and resolver checks:
`evidence/alg19-public-fixtures-20261215/`.

## Zones

| Zone | Algorithms | Fault | Porkbun NS / DS ids | Published DS |
|---|---|---|---|---|
| `bad-ds18.sk8scott.love` | 18 | wrong DS digest published at Porkbun | DS 611348178, NS 611348166 | 28682 18 2 947c2d384e7307038ed3da5bbab65c8f7adfd3b2f5dd7f7cd219f7cefa2c489a |
| `bad-ds19.sk8scott.love` | 19 | wrong DS digest published at Porkbun | DS 611348212, NS 611348191 | 30532 19 2 dc4cfc7d37a6c8702a70c337b04754be6614f2a96766d4a914c1addbb2d0f9e0 |
| `bad-key18.sk8scott.love` | 18 | DNSKEY RRSIG 18 corrupted | DS 611348125, NS 611348122 | 18179 18 2 b322d1c7ded993d1c8b30c27337c59715562567c2323b575245ae18e6e893a9b |
| `bad-key19.sk8scott.love` | 19 | DNSKEY RRSIG 19 corrupted | DS 611348157, NS 611348127 | 18209 19 2 180ec4c4d32edb2744a9a9902730043be39b7980855d9ceb30585643dd0df874 |
| `cccp13-19.sk8scott.love` | 13+19 | www A RRSIG 19 corrupted; 13 path valid | DS 611347999, DS 611348008, NS 611347978 | 13474 13 2 425f2f1708424b5be8cb67c26fb0c1b42606b85f49e958d37ab39bc2a32f9514; 42734 19 2 229df2650a46d2e55049e1b8427a1b6df111638419299b983538e5600c7f8a5f |
| `cccp18.sk8scott.love` | 18 | www A RRSIG 18 corrupted | DS 611347973, NS 611347962 | 11998 18 2 f4b33f88d8246bb247b3124ca39d6e80faf4ba7e07e76c7256cc0a6f1bc5f488 |
| `downgrade-pq.sk8scott.love` | 18+19 | 18+19: invalid 19 www A RRSIG; 18 valid | DS 611348344, DS 611348358, NS 611348326 | 25031 18 2 b4bad125c33d96a25868bab86b219799c5153ab340dcbe19469b35f9165a8ed8; 38685 19 2 f4879e51b7a7b8b32cf620f62d1e680e0de2e78e57acad5cac3306dd9c757669 |
| `downgrade19.sk8scott.love` | 13+19 | 13+19: missing 19 www A RRSIG; 13 valid | DS 611348256, DS 611348244, NS 611348223 | 38653 19 2 06f2e0ba79025a5deca72b60d20946f9c80cfe705aa3f02a714ff1883a1af821; 60919 13 2 517421e5d3ef9817d2246834aedac67828d5baa2cf05755a6d6c09145cfacc7c |
| `expired18.sk8scott.love` | 18 | apex A RRSIG 18 expired | DS 611348041, NS 611348019 | 48670 18 2 a132ccdb4dc0d1e11e0f20a5f4f56eeb78f6ce91b39b42355a36f1799782b7a8 |
| `expired19.sk8scott.love` | 19 | apex A RRSIG 19 expired | DS 611348067, NS 611348045 | 9963 19 2 1404a054c089a2398f8a8380d46a935ffc400cabb0051cc68c0be84868c44edb |
| `future18.sk8scott.love` | 18 | apex A RRSIG 18 inception in future | DS 611348084, NS 611348077 | 12124 18 2 1c7cd3d3487fd26334e1053ef4881270e2a2bf7fc829ebfd212021789fc09bd7 |
| `future19.sk8scott.love` | 19 | apex A RRSIG 19 inception in future | DS 611348113, NS 611348101 | 26937 19 2 4747e4c86ec895bae9d31196305c9c5ddaa467cd1dd52ed9d0b106405d435c5b |
| `reverse-pq.sk8scott.love` | 18+19 | 18+19: invalid 18 www A RRSIG; 19 valid | DS 611348392, DS 611348409, NS 611348368 | 33671 18 2 35c6782bcd1bb9b0bfce08cd060d9802c44c19ef4d43141399885ed04bfcedd4; 41815 19 2 44959ce7ab73484fae6256955eb81c91aad27435f242811c037cfdd6cb31e58f |
| `upgrade19.sk8scott.love` | 13+19 | 13+19: invalid 13 www A RRSIG; 19 valid | DS 611348315, DS 611348289, NS 611348273 | 18151 19 2 bca700f6e14fdfb43fb0b9cdf1f847cb44f9ac2f3a464b41433aa590730f2868; 36940 13 2 08be254200af75354b7b7e3ada74f0db3797bcb5030c19837e3aa400452586e3 |

## Expected queries (patched Unbound, harden-algo-downgrade: yes)

| Zone | Query | Expected |
|---|---|---|
| `bad-ds18.sk8scott.love` | www A | bogus |
| `bad-ds19.sk8scott.love` | www A | bogus |
| `bad-key18.sk8scott.love` | www A | bogus |
| `bad-key19.sk8scott.love` | www A | bogus |
| `cccp13-19.sk8scott.love` | www A | bogus |
| `cccp18.sk8scott.love` | www A | bogus |
| `downgrade-pq.sk8scott.love` | www A | bogus |
| `downgrade19.sk8scott.love` | www A | bogus |
| `expired18.sk8scott.love` | apex A | bogus (www A remains secure) |
| `expired19.sk8scott.love` | apex A | bogus (www A remains secure) |
| `future18.sk8scott.love` | apex A | bogus (www A remains secure) |
| `future19.sk8scott.love` | apex A | bogus (www A remains secure) |
| `reverse-pq.sk8scott.love` | www A | bogus |
| `upgrade19.sk8scott.love` | www A | bogus |

## Notes

- `bad-ds18` / `bad-ds19`: published DS digest is deliberately wrong; correct DS is kept in the manifest.
- `expired18` / `expired19`: apex A RRSIG is expired; `www A` remains secure.
- `future18` / `future19`: apex A RRSIG inception is 7 days ahead; `www A` remains secure.
- `cccp18`: only `www A` RRSIG 18 is corrupted; apex remains secure.
- `cccp13-19`: `www A` RRSIG 19 corrupted; 13 path valid; apex remains secure.
- Policy pair zones put the fault on `www A`; apex remains valid on both algorithms.
- Keys: `valkyrie/credentials/alg19-fixtures/` (test-only).
- Resolver observations: `evidence/alg19-public-fixtures-20261215/resolver-checks.txt`.

## Later fixtures — 2026-12-15

Added after the first wave: `cccp19` (migration target; legacy `cccp` retired
2026-12-15: Porkbun NS/DS deleted, Kenzie zone/sign entry removed, page cut
over to `cccp19`), `nsec3-18/19`, and `wildcard18/19`.

| Zone | Algorithms | Fault / feature | Porkbun NS / DS ids | Published DS |
|---|---|---|---|---|
| `cccp19.sk8scott.love` | 19 | www A RRSIG 19 corrupted | DS 611350313, NS 611350305 | 61790 19 2 b8e94b16513e19fa64f7b30d22fa6c21f526fa520a71581834e1e5b45b181089 |
| `nsec3-18.sk8scott.love` | 18 | NSEC3 denial of existence (alg 18) | DS 611350346, NS 611350328 | 35210 18 2 f137dbb105234964614e749b24658d35439c4dd998380ffd0dea5800dbcb29ab |
| `nsec3-19.sk8scott.love` | 19 | NSEC3 denial of existence (alg 19) | DS 611350380, NS 611350361 | 40027 19 2 8aea078189b879c0fc236f3700d7ff6f7214f653a4b9ddcdb45c461d6ddc3e5a |
| `wildcard18.sk8scott.love` | 18 | signed wildcard answer (alg 18) | DS 611350402, NS 611350389 | 42706 18 2 4b716825b2ff7b150be42feac5558d5cf3ec5a9c1f473e74940126a808ecb299 |
| `wildcard19.sk8scott.love` | 19 | signed wildcard answer (alg 19) | DS 611350429, NS 611350413 | 61442 19 2 ce0003e745b9ecde28844371ebcfba750737d38b18344e239b2a4076a31b4bc3 |

Evidence: `evidence/alg19-public-fixtures-later-20261215/`.

All 19 failure/policy and feature fixtures were regenerated 2026-12-15 with
RFC 8976 ZONEMD SHA-384 and SHA-512 records (same keys, base time and DS
values); evidence `evidence/alg19-public-fixtures-zonemd-20261215/`.
`rollover19.sk8scott.love` public cycle S1–S5 completed 2026-12-15:
final DNSKEY tags `22027`/`33421`, DS2 tag `22027` (Porkbun id `611418125`),
DS1 id `611414900` deleted; NS `611414895`. See
`records/ALG19-ROLLOVER19-PUBLIC.md` and
`evidence/alg19-rollover19-cycle-20261215/`.
R710 lab-first trial and live `.polkadot` drill passed:
`evidence/alg19-rollover-lab-20261215/`,
`evidence/alg19-polkadot-rollover-20261215/`.
