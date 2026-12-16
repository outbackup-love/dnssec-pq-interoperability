# Public test zones

The `sk8scott.love` test family is served by patched NSD on Kenzie (IPv4, IPv6 and tailnet) and delegated through Porkbun to `ns-mtl.sk8scott.love.` with TTL 300. Every zone publishes RFC 8976 ZONEMD SIMPLE SHA-384 and SHA-512 records signed by its ZSKs. Baseline zones carry the full showme record suite (all supported zone-input record types) and are re-signed by the weekly signer; feature and failure zones are static fixtures. `rollover19.sk8scott.love` was retired on 2026-12-16.

## Baseline zones

| Zone | Algorithms | Role | Keys / notes |
|---|---|---|---|
| `thirteen.sk8scott.love` | 13 | Algorithm-13 record suite | KSK `16561`, ZSK `800`; DS `16561 13 2 35b0…fadf`. |
| `quanta-classic.sk8scott.love` | 13+18+19 | Triple-algorithm record suite | Three KSK/ZSK pairs; all three resolver paths. |
| `quantum-jewels.sk8scott.love` | 18+19 | Dual post-quantum record suite | DS 18 and DS 19; Cloudflare uses alg 18. |
| `nineteen.sk8scott.love` | 19 | Algorithm-19-only record suite | KSK `52625`, ZSK `46255`. |
| `eighteen.sk8scott.love` | 18 | Algorithm-18-only record suite | KSK `8449`, ZSK `31530`. |
| `3teen-9teen.sk8scott.love` | 13+19 | Classical + algorithm-19 record suite | KSK/ZSK `22257`/`61585`, `64905`/`38278`. |

## Application endpoints and compact denial

The six baseline zones also carry the application profile from
`mint/showme-app-profile.json` (`gen-showme-zone.py --app-profile`):

- `app.<zone>` — A/AAAA and HTTPS for the showme test endpoint server; the
  Let's Encrypt certificate issued under the zone CAA (`letsencrypt.org`);
  `_443._tcp.app.<zone>` TLSA `3 1 1` matches the live SPKI.
- `smtp.<zone>` — A/AAAA, `MX 10 smtp`, SMTP 25 STARTTLS plus 465/993 TLS
  listeners; `_25._tcp`, `_465._tcp`, `_993._tcp` TLSA `3 1 1` match the live
  SPKI.
- `ssh.<zone>` — A/AAAA and three SSHFP SHA-256 records matching the live
  OpenSSH host keys.
- RFC 7929/8162 hashed owners for `showme@<zone>` carry SMIMEA `3 0 1`/`3 1 1`
  and OPENPGPKEY; the RFC 9980 key is also published at its hashed owner.

`nxname.thirteen.sk8scott.love` is delegated from `thirteen` with its DS in
the `thirteen` zone. The authoritative responder `mint/compact-auth-server.py`
signs RFC 9824 compact NSEC NODATA responses on demand with `NXNAME` and
returns FORMERR for explicit NXNAME queries.

## Feature zones

All are static fixtures signed with the Mint signer; these zones are valid.

| Zone | Algorithms | Feature | Expected at patched Unbound |
|---|---|---|---|
| `nsec3-18.sk8scott.love` | 18 | NSEC3 denial of existence | Secure, NSEC3 proof |
| `nsec3-19.sk8scott.love` | 19 | NSEC3 denial of existence | Secure, NSEC3 proof |
| `wildcard18.sk8scott.love` | 18 | Signed `*` A record | `anything.<zone>` secure |
| `wildcard19.sk8scott.love` | 19 | Signed `*` A record | `anything.<zone>` secure |

## Failure and policy zones

All are static fixtures signed with the Mint signer.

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

`mint/resolver-matrix.py` queries a zone list through all configured resolvers and writes `matrix.json` and `matrix.md`. The repository includes a 25-zone snapshot across:

- authoritative Kenzie NSD;
- patched Unbound 1.21.0 with `harden-algo-downgrade: yes`;
- Cloudflare 1.1.1.1, Google 8.8.8.8 and Quad9 9.9.9.9;
- stock BIND 9.21.28 and stock Unbound 1.21.0.

Observed resolver classes:

| Resolver | Observed validation | Behavior summary |
|---|---|---|
| Patched Unbound 1.21.0 | 13, 18, 19 | Returns `ad` on all 10 valid zones; `SERVFAIL` on all 15 failure/policy zones with harden on. |
| Cloudflare 1.1.1.1 | 13, 18 | Validates alg 13 and 18 paths; alg-19-only zones return insecure or EDE 1. |
| Google 8.8.8.8, Quad9 9.9.9.9 | 13 | Return `ad` only where a valid alg-13 path exists. |
| Stock BIND 9.21.28 | 13, 18 | Validates alg 18 and 13 paths; no alg 19. |
| Stock Unbound 1.21.0 | 13 | Validates alg 13 path; treats alg 18/19 as unsupported. |

Record-type and ZONEMD results are captured in `evidence/alg19-resolver-matrix-20261215-refresh/` and `evidence/alg19-zonemd-20261215/`.
