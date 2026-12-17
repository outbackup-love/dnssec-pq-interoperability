# Public test zones

The `sk8scott.love` test family is served by patched NSD on Kenzie (IPv4, IPv6 and tailnet) and delegated through Porkbun to `ns-mtl.sk8scott.love.` with TTL 300. Every zone publishes RFC 8976 ZONEMD SIMPLE SHA-384 and SHA-512 records signed by its ZSKs. Baseline zones carry the full showme record suite and application profile, and are re-signed by the weekly signer. Feature and failure zones are static fixtures. `rollover19.sk8scott.love` was retired on 2026-12-16.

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
- `smtp.<zone>`: A/AAAA, `MX 10 smtp`, SMTP 25 STARTTLS and TLS listeners on 465 and 993; TLSA records at `_25`, `_465` and `_993` match the live certificate SPKI.
- `ssh.<zone>`: A/AAAA and three SSHFP SHA-256 records matching the live OpenSSH host keys.
- RFC 7929 and 8162 hashed owners for `showme@<zone>` carry SMIMEA `3 0 1` and `3 1 1` and OPENPGPKEY. The RFC 9980 key is published at its hashed owner.

`nxname.thirteen.sk8scott.love` is delegated from `thirteen` with its DS in the `thirteen` zone. The responder `tools/compact-auth-server.py` signs RFC 9824 compact NSEC NODATA responses on demand with `NXNAME` and returns FORMERR for explicit NXNAME queries.

## postquantum.love validation parent

`postquantum.love` is a separate public validation parent bought at Porkbun on 2026-12-16. Porkbun serves the parent with RSA/ECDSA-signature algorithm 13 (DS `2371 13 2 2E77086E…10A52115` at `.love`); the default parking records were removed. Eleven children delegate to `ns.postquantum.love.` on Onesies and are signed with Mint (NSEC, 30-day validity, apex and `www` A/AAAA). `quantum-pentagon.postquantum.love` is signed with algorithms 13, 17, 18, 19 and 23 and carries dual SHA-384 and SHA-512 ZONEMD.

| Zone | Algorithms |
| --- | --- |
| `thirteen.postquantum.love` | 13 |
| `fourteen.postquantum.love` | 14 |
| `fifteen.postquantum.love` | 15 |
| `sixteen.postquantum.love` | 16 |
| `eighteen.postquantum.love` | 18 |
| `nineteen.postquantum.love` | 19 |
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
| `nineteen` | 19 | no AD | no AD | no AD | AD |
| `3teen-8teen` | 13+18 | AD | AD | AD | AD |
| `3teen-9teen` | 13+19 | AD | AD | AD | AD |
| `8teen-9teen` | 18+19 | AD | no AD | no AD | AD |
| `quanta-classic` | 13+18+19 | AD | AD | AD | AD |
| `quantum-pentagon` | 13+17+18+19+23 | AD | AD | AD | AD |

Evidence: `evidence/postquantum-love-20261216/` and `evidence/quantum-pentagon-20261216/` (signed snapshots, DS files, resolver AD matrices, `delv`, trace, Assay, Chain-ganger and ZonedUp output). `delv @1.1.1.1` locally validates 13–16 and marks `eighteen`/`nineteen` `unsigned answer`. Porkbun child DS API accepts digest types 1, 2 and 4 only, so the live `quantum-pentagon` parent DS records are SHA-256 type 2; the Mint `.ds` file keeps native digest type 6 for algorithm 17 and type 5 for algorithm 23 and both DS sets pass Assay.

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

`tools/resolver-matrix.py` queries a zone list through configured resolvers and writes JSON and Markdown. The repository includes a 25-zone snapshot across:

- authoritative Kenzie NSD;
- patched Unbound 1.21.0 with `harden-algo-downgrade: yes`;
- Cloudflare 1.1.1.1, Google 8.8.8.8 and Quad9 9.9.9.9;
- stock BIND 9.21.28 and stock Unbound 1.21.0.

Observed resolver classes:

| Resolver | Observed validation | Behaviour summary |
|---|---|---|
| Patched Unbound 1.21.0 | 13, 14, 15, 16, 18, 19 | Returns `ad` on all 10 valid sk8scott zones and all 10 draft 05 postquantum.love zones; `SERVFAIL` on all 15 sk8scott failure and policy zones with harden on. The draft 05 build rejects the two draft 07 zones, `draft07.postquantum.love` and `nineteen.postquantum.love`; both validate with `ad` on the draft 07 patched build. |
| Cloudflare 1.1.1.1 | 13, 14, 15, 18 | Validates algorithm-13, 14, 15 and 18 paths; algorithm-16 and algorithm-19-only zones return insecure or no AD. |
| Google 8.8.8.8 | 13, 14, 15 | Returns `ad` for algorithm-13, 14 and 15 paths; no AD for 16, 18 or 19. |
| Quad9 9.9.9.9 | 13, 14, 15, 16 | Returns `ad` for algorithm-13, 14, 15 and 16 paths; no AD for 18 or 19. |
| Stock BIND 9.21.28 | 13, 18 | Validates algorithm-18 and algorithm-13 paths; no algorithm 19. |
| Stock Unbound 1.21.0 | 13 | Validates algorithm-13 path; treats algorithms 18 and 19 as unsupported. |

Resolver matrix captures: `evidence/alg19-resolver-matrix-20261215-refresh/`. Live application and compact-denial checks: `evidence/showme-applications-20261216/`.
