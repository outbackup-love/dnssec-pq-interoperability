# draft07.postquantum.love public lab zone — 2026-12-17

New algorithm-19 lab child created beside the eleven draft 05 children under
`postquantum.love`. Mint signed it with `--mtl-draft 07` (no `0x01` MTL-Type
octet; full signatures start with Flags `0x0000`), lab host BIND served it
without deduplication, NS-Global carried the full signatures unchanged, and
Porkbun delegated it with a SHA-256 DS.

- Zone: `draft07.postquantum.love`
- Primary: lab host BIND `139.99.227.152`, serial `2026121701`
- Secondary: `ns-global.kjsl.com`, serial `2026121701`
- DS: `60998 19 2 50F92EE8E04C1134FE53601A4FAD9763F82F24D7CD5A798860E17DE6661BC532`
- Porkbun ids: NS `611997011` (`ns.postquantum.love.`), NS `611997375`
  (`ns-global.kjsl.com.`), DS `611997058`; NS-Global request
  `53b236a9-a6ad-4601-a5e0-ba73cdbc76c3`.
- RRSIG A 19 expiry `20270116102557` UTC, about 30 days.
- Resolver results: Cloudflare, Google and Quad9 returned NOERROR with data
  and the algorithm-19 RRSIG without `ad`; lab host draft 05 patched Unbound
  returned SERVFAIL; local draft 07 patched Unbound returned NOERROR with `ad`
  and logged `MTL signature (19) - Full Signature Verification SUCCESS!`;
  NS-Global and primary returned authoritative data with the algorithm-19
  RRSIG.
- Monitor: `tools/monitor-draft07-zone.py` reports `RESULT PASS` for serial
  parity, 719.9 hours of RRSIG lifetime, parent DS presence and draft 07
  validator `ad`.

`parity.txt` records the primary and NS-Global match and preserved RRSIG
algorithm; `resolver-matrix.txt` and `monitor.txt` record the live checks;
`draft07-unbound-query.txt` and `draft07-unbound-log.txt` record the local
draft 07 validator; `porkbun-draft07.json` and `delegation.txt` record parent
records and ids. `draft07.postquantum.love.{zone,signed,ds}` are the unsigned,
signed and DS snapshots. `SHA256SUMS` covers the files.
