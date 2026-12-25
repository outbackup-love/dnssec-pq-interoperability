# Public test zones

The `sk8scott.love` test family is served by patched NSD on a public lab authoritative server (IPv4 and IPv6) and delegated through Porkbun to `ns-mtl.sk8scott.love.` with TTL 300. Every zone in the 25-zone family publishes RFC 8976 ZONEMD SIMPLE SHA-384 and SHA-512 records signed by its ZSKs. Baseline zones carry the full showme record suite and application profile; the six baseline suites were signed with `ldns-signzone` from RFC 3597 generic inputs (`evidence/showme-existing-suite-20261216/`) and are re-signed by the weekly signer. Feature and failure zones are static Mint-signed fixtures. `rollover19.sk8scott.love` was retired on 2026-12-16 (legacy `cccp.sk8scott.love` retired on 2026-12-15).

The public estate spans 40 delegated zones (25 `sk8scott.love` zones, 12 `postquantum.love` children, `9teen-bind.outbackup.love` and the algorithm 19 roots `algorithm-apostle.com` and `zone-zealot.net`) plus the compact-denial child `nxname.thirteen.sk8scott.love`. The resolver-matrix fixture `fixtures/public-matrix-config.json` carries the current 25-zone `sk8scott.love` set (`thirteen.sk8scott.love` replaces retired `rollover19.sk8scott.love`); the archived 2026-12-15 matrix capture retains the earlier composition (`rollover19`, no `thirteen`). Live DNS wire, RRSIG payload and resolver AD/EDE observations for six zones across `postquantum.love` and `9teen-bind.outbackup.love` are in `evidence/alg18-19-live-wire-20261220/`.

## Baseline zones

| Zone | Algorithms | Role | Keys and notes |
|---|---|---|---|
| `thirteen.sk8scott.love` | 13 | Algorithm-13 record suite | KSK `16561`, ZSK `800`; DS `16561 13 2 35b0...fadf`. |
| `quanta-classic.sk8scott.love` | 13+18+19 | Triple-algorithm record suite | Three KSK/ZSK pairs; all three resolver paths. |
| `quantum-jewels.sk8scott.love` | 18+19 | Dual post-quantum record suite | DS 18 and DS 19; Cloudflare validates algorithm 18. |
| `nineteen.sk8scott.love` | 19 | Algorithm-19-only record suite | KSK `52625`, ZSK `46255`. |
| `eighteen.sk8scott.love` | 18 | Algorithm-18-only record suite | KSK `8449`, ZSK `31530`. |
| `3teen-9teen.sk8scott.love` | 13+19 | Classical and algorithm-19 record suite | KSK/ZSK `22257`/`61585`, `64905`/`38278`. |

## Application endpoints and compact denial

The six baseline zones use the profile in `fixtures/showme/showme-app-profile.json` through `tools/gen-showme-zone.py --app-profile`:

- `app.<zone>`: A/AAAA and HTTPS for the showme test endpoint server, with a Let's Encrypt certificate issued under zone CAA `letsencrypt.org`; `_443._tcp.app.<zone>` TLSA `3 1 1` matches the live certificate SPKI.
- `smtp.<zone>`: A/AAAA and TLSA records at `_25`, `_465` and `_993` matching the live certificate SPKI; apex `<zone>` carries `MX 10 smtp.<zone>`; SMTP 25 STARTTLS and TLS listeners on 465 and 993.
- `ssh.<zone>`: A/AAAA and three SSHFP SHA-256 records matching the live OpenSSH host keys.
- RFC 7929 and 8162 hashed owners for `showme@<zone>` carry SMIMEA `3 0 1` and `3 1 1` and OPENPGPKEY. The RFC 9980 key is published at its hashed owner.

`nxname.thirteen.sk8scott.love` is delegated from `thirteen` to `smtp.thirteen.sk8scott.love.` with its DS in the `thirteen` zone. The responder `tools/compact-auth-server.py` signs RFC 9824 compact NSEC NODATA responses on demand with `NXNAME` and returns FORMERR for explicit NXNAME queries. The 2026-12-16 archive records Cloudflare AD and Google/Quad9 SERVFAIL; observed 2026-12-21, Cloudflare and Quad9 return AD and Google returns SERVFAIL. This child has no ZONEMD.

## postquantum.love validation parent

`postquantum.love` is a separate public validation parent bought at Porkbun on 2026-12-16. Porkbun serves the parent with ECDSA P-256 algorithm 13 (DS `2371 13 2 2E77086E…10A52115` at `.love`); the default parking records were removed. Twelve children delegate to `ns.postquantum.love.` and `ns-global.kjsl.com.` and are signed with Mint (NSEC, 30-day validity, apex and `www` A/AAAA). `quantum-pentagon.postquantum.love` is signed with algorithms 13, 17, 18, 19 and 23, is served by lab BIND 9.21.28, and carries dual SHA-384 and SHA-512 ZONEMD. `nineteen.postquantum.love` and `draft07.postquantum.love` serve draft 07 framing; the other algorithm-19 children use draft 05 framing.

| Zone | Algorithms |
| --- | --- |
| `thirteen.postquantum.love` | 13 |
| `fourteen.postquantum.love` | 14 |
| `fifteen.postquantum.love` | 15 |
| `sixteen.postquantum.love` | 16 |
| `eighteen.postquantum.love` | 18 |
| `nineteen.postquantum.love` | 19 (draft 07) |
| `draft07.postquantum.love` | 19 (draft 07) |
| `3teen-8teen.postquantum.love` | 13+18 |
| `3teen-9teen.postquantum.love` | 13+19 |
| `8teen-9teen.postquantum.love` | 18+19 |
| `quanta-classic.postquantum.love` | 13+18+19 |
| `quantum-pentagon.postquantum.love` | 13+17+18+19+23 |

Resolver AD matrix for `www.<zone>.postquantum.love A +dnssec`:

| zone | algs | Cloudflare `1.1.1.1` | Google `8.8.8.8` | Quad9 `9.9.9.9` | Patched Unbound `:5357` |
| --- | --- | --- | --- | --- | --- |
| `thirteen` | 13 | AD | AD | AD | AD |
| `fourteen` | 14 | AD | AD | AD | AD |
| `fifteen` | 15 | AD | AD | AD | AD |
| `sixteen` | 16 | no AD | no AD | AD | AD |
| `eighteen` | 18 | AD | no AD | no AD | AD |
| `nineteen` | 19 (draft 07) | no AD | no AD | no AD | AD (draft 07 build) |
| `draft07` | 19 (draft 07) | no AD | no AD | no AD | AD (draft 07 build) |
| `3teen-8teen` | 13+18 | AD | AD | AD | AD |
| `3teen-9teen` | 13+19 | AD | AD | AD | AD |
| `8teen-9teen` | 18+19 | AD | no AD | no AD | AD |
| `quanta-classic` | 13+18+19 | AD | AD | AD | AD |
| `quantum-pentagon` | 13+17+18+19+23 | AD | AD | AD | AD |

Evidence: `evidence/postquantum-love-20261216/`, `evidence/quantum-pentagon-20261216/`, `evidence/alg19-draft07-zone-20261217/`, `evidence/alg19-draft07-cutover-20261217/` and `evidence/alg18-19-live-wire-20261220/` (signed snapshots, DS files, resolver AD matrices, `delv`, trace, Assay, Chain-ganger, ZonedUp and live wire output). Archived signed snapshots are serial `2026121601` for the initial ten children and `quantum-pentagon`, `2026121701` for `draft07`, and `2026121703` for cut-over `nineteen`; live serials on 2026-12-20/21 are `2026121702` for ten children (including `draft07`) and `2026121703` for `nineteen` and `quantum-pentagon`. `delv @1.1.1.1` locally validates 13–16 and marks `eighteen`/`nineteen` `unsigned answer` (2026-12-16 capture). The draft 05 patched Unbound build rejects draft 07 `draft07` and `nineteen`; the draft 07 patched build returns AD for both. Porkbun child DS API accepts digest types 1, 2 and 4 only, so the live `quantum-pentagon` parent DS records are SHA-256 type 2; the Mint `.ds` file keeps native digest type 6 for algorithm 17 and type 5 for algorithm 23 and both DS sets pass Assay.

## Algorithm 19 roots

| Zone | Algorithms | Notes |
| --- | --- | --- |
| `algorithm-apostle.com` | 18+19 | Verisign root DS experiment 2026-12-22, Mint alg 18+19 draft 07; apex DNSKEY and RRSIG sets carry 18 and 19. |
| `zone-zealot.net` | 13+18+19 | Verisign root DS experiment 2026-12-22, Mint alg 18+19 draft 07; apex DNSKEY and RRSIG sets carry 13, 18 and 19. |

Both zones delegate to `ns-mtl.sk8scott.love.` and `ns.postquantum.love.`, publish the TXT record `<zone> Verisign root DS experiment 2026-12-22 Mint alg18+19 draft07`, and answer `ad` through the patched Unbound validator (TCP 5357) and from 1.1.1.1. Parent DS records (digest type 2, SHA-256): `algorithm-apostle.com` 18 and 19; `zone-zealot.net` 13, 18 and 19.

## BIND algorithm-19 public trial

`9teen-bind.outbackup.love` is the public trial zone for the native BIND algorithm-19 implementation. It is signed with algorithms 13 and 19 by Mint `--mtl-draft 07`, with multi-leaf node sets and separate ZONEMD node sets, and served by patched BIND 9.21.30-dev primary `eminem.outbackup.love` (A `103.100.37.56`) with public secondary NS-Global `ns-global.kjsl.com` (current A `23.128.97.53`, AAAA `2607:7c80:53::53`; archived propagation summary lists IPv4 `204.87.183.53`, which also answered serial `2026122004` on 2026-12-21). Earlier serials used patched BIND `dnssec-signzone -W single` signatures; the current zone is Mint-signed. Serial `2026122004`:

- 35 algorithm-13 and 35 algorithm-19 RRSIGs; DNSKEY tags `35700`/`55357` (alg 13 KSK/ZSK) and `53237`/`62978` (alg 19 KSK/ZSK).
- Parent publishes DS13 `35700 13 2 CE65C6F7…1F7D5E` only; the parent API refused DS19 (`Invalid field: Algorithm`), so the public chain validates through algorithm 13 while algorithm 19 signatures travel in-zone.
- Dual RFC 8976 ZONEMD SHA-384 and SHA-512 over the signed zone.
- NAPTR `SIPS+D2T`, `SIP+D2T`, `SIP+D2U` and SRV `_sips._tcp`/`_sip._tcp`/`_sip._udp` target `sip.outbackup.love.` for `inhuman@9teen-bind.outbackup.love`; SIP OPTIONS returns `200 OK` over IPv4/IPv6 UDP/TCP/TLS. Apex and `www` return HTTP 308 to `https://outbackup.love/quantum-jewels`. `seal.9teen-bind.outbackup.love` carries the Mint draft 07 / ZONEMD TXT record.
- Assay authenticated profiles pass with DS13 and with DS19; `ZonedUp --require-all` validates both digests; BIND `dnssec-verify` reports fully signed for `ECDSAP256SHA256` and `MTLMLDSA44`; `named-checkzone` loads serial `2026122004` (DNSSEC signed).
- Cloudflare, Google and Quad9 return AD for the Mint-signed serial `2026122004` through the algorithm-13 chain. Earlier BIND-signed serial `2026122002` history is in the public package/MR; repository capture files cover serial `2026122004`.

Evidence: `evidence/alg19-bind-live-20261220/`. BIND upstream scope and limits: `docs/BIND-ALG19.md`.

## Feature zones

Static fixtures signed with Mint; these zones are valid.

| Zone | Algorithms | Feature | Expected at patched Unbound |
|---|---|---|---|
| `nsec3-18.sk8scott.love` | 18 | NSEC3 denial of existence | Secure, NSEC3 proof |
| `nsec3-19.sk8scott.love` | 19 | NSEC3 denial of existence | Secure, NSEC3 proof |
| `wildcard18.sk8scott.love` | 18 | Signed `*` A record | `anything.<zone>` secure |
| `wildcard19.sk8scott.love` | 19 | Signed `*` A record | `anything.<zone>` secure |

## Failure and policy zones

Static fixtures signed with Mint.

| Zone | Algorithms | Fault | Expected at patched Unbound |
|---|---|---|---|
| `bad-ds18.sk8scott.love` | 18 | Wrong published DS digest | `www` bogus |
| `bad-ds19.sk8scott.love` | 19 | Wrong published DS digest | `www` bogus |
| `bad-key18.sk8scott.love` | 18 | DNSKEY RRSIG 18 corrupted | `www` bogus |
| `bad-key19.sk8scott.love` | 19 | DNSKEY RRSIG 19 corrupted | `www` bogus |
| `cccp18.sk8scott.love` | 18 | `www` A RRSIG 18 corrupted | `www` bogus |
| `cccp19.sk8scott.love` | 19 | `www` A RRSIG 19 corrupted | `www` SERVFAIL |
| `cccp13-19.sk8scott.love` | 13+19 | `www` A RRSIG 19 corrupted; 13 valid | `www` bogus under harden |
| `downgrade-pq.sk8scott.love` | 18+19 | `www` A RRSIG 19 corrupted; 18 valid | `www` bogus under harden |
| `downgrade19.sk8scott.love` | 13+19 | `www` A RRSIG 19 omitted; 13 valid | `www` bogus under harden |
| `upgrade19.sk8scott.love` | 13+19 | `www` A RRSIG 13 corrupted; 19 valid | `www` bogus under harden |
| `reverse-pq.sk8scott.love` | 18+19 | `www` A RRSIG 18 corrupted; 19 valid | `www` bogus under harden |
| `expired18.sk8scott.love` | 18 | Apex A RRSIG expired | Apex A bogus; `www` secure |
| `expired19.sk8scott.love` | 19 | Apex A RRSIG expired | Apex A bogus; `www` secure |
| `future18.sk8scott.love` | 18 | Apex A RRSIG inception +7 days | Apex A bogus; `www` secure |
| `future19.sk8scott.love` | 19 | Apex A RRSIG inception +7 days | Apex A bogus; `www` secure |

## Resolver matrix

`tools/resolver-matrix.py` queries a zone list through configured resolvers and writes JSON and Markdown. Its defaults are public resolvers; add authoritative or lab endpoints with `--resolvers-file` (JSON list of `[name, server, port, description]`). The repository includes an archived 2026-12-15 25-zone snapshot across:

- the authoritative lab NSD server;
- patched Unbound 1.21.0 with `harden-algo-downgrade: yes`;
- Cloudflare 1.1.1.1, Google 8.8.8.8 and Quad9 9.9.9.9;
- stock BIND 9.21.28 and stock Unbound 1.21.0.

The archived 2026-12-15 capture used the then-current valid set (`rollover19`, no `thirteen`) and the resolver versions below; `fixtures/public-matrix-config.json` now carries the current valid set (`thirteen`, no `rollover19`) and the archived matrix has not been recaptured. The 25-zone matrix JSON contains `sk8scott.love` rows; `postquantum.love` AD observations are from the 2026-12-16/17 captures. Current patched-stack validator evidence uses Unbound 1.26.3 (`evidence/alg19-validator-upgrade-20261221/`).

Observed resolver classes (2026-12-15 capture, plus later postquantum captures where noted):

| Resolver | Observed validation | Behaviour summary |
|---|---|---|
| Patched Unbound 1.21.0 | 13, 14, 15, 16, 18, 19 | Returns `ad` on all 10 valid zones in the 2026-12-15 sk8scott snapshot and all 10 draft 05 postquantum.love zones in the 2026-12-16 capture; `SERVFAIL` on all 15 sk8scott failure and policy zones with harden on. `thirteen` passes in the 2026-12-16 showme suite capture. The draft 05 build rejects the two draft 07 zones, `draft07.postquantum.love` and `nineteen.postquantum.love`; both validate with `ad` on the draft 07 patched build. |
| Cloudflare 1.1.1.1 | 13, 14, 15, 18 | Validates algorithm-13, 14, 15 and 18 paths; algorithm-16 and algorithm-19-only zones return insecure or no AD. |
| Google 8.8.8.8 | 13, 14, 15 | Returns `ad` for algorithm-13, 14 and 15 paths; no AD for 16, 18 or 19. |
| Quad9 9.9.9.9 | 13, 14, 15, 16 | Returns `ad` for algorithm-13, 14, 15 and 16 paths; no AD for 18 or 19. |
| Stock BIND 9.21.28 | 13, 18 | Validates algorithm-18 and algorithm-13 paths; no algorithm 19. |
| Patched BIND 9.21.30-dev (experimental draft 07) | 13, 18, 19 | Local patched builds sign and validate algorithm-19 draft 07; `dnssec-verify` accepts Mint draft 07 full/multi-leaf and dedup zones and rejects draft 05. Upstream review only; not an ISC-accepted or production release. See `docs/BIND-ALG19.md`. |
| Stock Unbound 1.21.0 | 13 | Validates algorithm-13 path; treats algorithms 18 and 19 as unsupported. |

Resolver matrix captures: `evidence/alg19-resolver-matrix-20261215-refresh/`. Baseline suite and showme application checks: `evidence/showme-existing-suite-20261216/` (276 checks) and `evidence/showme-applications-20261216/` (122 application and 13 compact-denial checks). Static fixture snapshots: `evidence/alg19-public-fixtures-zonemd-20261215/`; retired cycle: `evidence/alg19-rollover19-cycle-20261215/`; BIND trial propagation: `evidence/alg19-bind-live-20261220/propagation-summary-20261220.md`. Live DNS wire, RRSIG payload and resolver AD/EDE observations for the six `postquantum.love` and `9teen-bind.outbackup.love` zones on 2026-12-20: `evidence/alg18-19-live-wire-20261220/`. The 2026-12-21 observations noted in this document are current checks, not archived captures.
