# `9teen-bind.outbackup.love` propagation summary — 2026-12-20

Zone: `9teen-bind.outbackup.love`
Serial: `2026122004`
Signing: Mint algorithm 13 + algorithm 19 draft 07 multi-leaf; separate
algorithm-19 ZONEMD node sets; ZONEMD SHA-384 and SHA-512.
Serving: patched BIND 9.21.30-dev primary, NS-Global secondary.

## Records and digests

- DNSKEY tags: alg 13 KSK `35700`, ZSK `55357`; alg 19 KSK `53237`, ZSK
  `62978`.
- DS13 `35700 13 2 CE65C6F7D3A26291A4232351DAF0827E4C044280B36D80C98F8A6B367A1F7D5E`
  published in the parent.
- DS19 `53237 19 2 5F83C8C46A689DF709F3E1CEA292FECA1F94900945F9448FE05C9FAFA0426824`
  present in the zone DS file; parent publication refused.
- ZONEMD `2026122004 1 1` SHA-384:
  `782ADB258ACE4A716BCAE924C3F4F6983F384D13275FBAAF6CD8BD0E517DEF85CEC0F9A80CF43D72B8E5E0DA86DC308F`
- ZONEMD `2026122004 1 2` SHA-512:
  `BBA359CACF3C4F96E1F9F1E73BB2E779DDCC7A4A2C1E558D161EDB8B01196A3EE00850F53C641D8D2D21F58AD3151DC62C31B5800D04B7816C5C3E39EEF61C10`
- NAPTR: `SIPS+D2T`, `SIP+D2T`, `SIP+D2U`.
- SRV: `_sips._tcp` 5061, `_sip._tcp` 5060, `_sip._udp` 5060 to
  `sip.outbackup.love.`
- `seal TXT "Mint draft07 multi-leaf + ZONEMD SHA-384 SHA-512 signed 2026-12-20"`.
- Apex and `www` HTTP 308 redirect to
  `https://outbackup.love/quantum-jewels`.

## Propagation

| Source | SOA serial | ZONEMD + RRSIG 13,19 | NAPTR/SRV + RRSIG 13,19 | seal TXT | Validation flag |
| --- | --- | --- | --- | --- | --- |
| Primary authoritative IPv4 `103.100.37.56` | `2026122004` | yes | yes | yes | `aa` |
| Primary authoritative IPv6 `2404:9400:5adc:6500::1` | `2026122004` | yes | yes | yes | `aa` |
| NS-Global IPv4 `204.87.183.53` | `2026122004` | yes | yes | yes | `aa` |
| NS-Global IPv6 `2607:7c80:53::53` | `2026122004` | yes | yes | yes | `aa` |
| Cloudflare IPv4 `1.1.1.1` | `2026122004` | yes | yes | yes | `ad` |
| Google IPv4 `8.8.8.8` | `2026122004` | yes | yes | yes | `ad` |
| Quad9 IPv4 `9.9.9.9` | `2026122004` | yes | yes | yes | `ad` |
| Cloudflare IPv6 `2606:4700:4700::1111` | `2026122004` | yes | yes | yes | `ad` |
| Google IPv6 `2001:4860:4860::8888` | `2026122004` | yes | yes | yes | `ad` |

Public resolvers validate the chain through the published algorithm-13 DS
(`ad`); the in-zone algorithm-19 RRSIGs are returned in the same answers.

## SIP and web checks

- SIP OPTIONS returns `SIP/2.0 200 OK` on IPv4 and IPv6 for UDP 5060, TCP
  5060 and TLS 5061 with `To: <sip:inhuman@9teen-bind.outbackup.love>`.
- NAPTR/SRV resolve to `sip.outbackup.love.`; TLS certificate SAN matches the
  SIP target; TLSA validates.
- Apex and `www` return HTTP 308 to `https://outbackup.love/quantum-jewels`,
  which returns HTTP 200.
