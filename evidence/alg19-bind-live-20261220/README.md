# Live `9teen-bind.outbackup.love` trial — serial `2026122004`

Public evidence for the algorithm 19 (MTL-ML-DSA-44 draft 07) trial zone
served by patched BIND 9.21.30-dev. The current zone is Mint-signed with
algorithms 13 and 19 draft 07, multi-leaf node sets, separate ZONEMD node
sets, SIP NAPTR/SRV discovery and a web redirect. The parent publishes DS13
only; the parent API refused DS19 (`Invalid field: Algorithm`), so public
validation anchors algorithm 13 while algorithm 19 signatures travel in-zone.

## Files

- `9teen-bind-2026122004.zone`: unsigned zone snapshot.
- `9teen-bind-2026122004.signed`: Mint-signed zone, serial `2026122004`,
  35 algorithm-13 and 35 algorithm-19 RRSIGs.
- `9teen-bind-2026122004.ds`: DS13 and DS19 digests.
- `9teen-bind-2026122004.assay-ds13.log`,
  `9teen-bind-2026122004.assay-ds19.log`: Assay authenticated profiles with
  `--mtl-draft 07 --require-algorithms 13,19`; both PASS.
- `9teen-bind-2026122004.zonemd.log`: ZonedUp reports both SHA-384 and
  SHA-512 ZONEMD valid (2 records, 2 valid).
- `9teen-bind-2026122004.bindverify.log`: patched BIND `dnssec-verify`
  reports `ECDSAP256SHA256` and `MTLMLDSA44` fully signed.
- `9teen-bind-2026122004.checkzone.log`: `named-checkzone` loads serial
  `2026122004 (DNSSEC signed)` OK.
- `sip-options-20261220.txt`: SIP OPTIONS `200 OK` on IPv4 and IPv6 UDP, TCP
  and TLS for the published SIP target.
- `web-redirect-20261220.txt`: apex and `www` HTTP 308 redirect to the public
  research page; Let's Encrypt certificate SANs.
- `propagation-summary-20261220.md`: sanitized propagation and public
  resolver summary. Raw internal deployment and secondary configuration logs
  are not included.
