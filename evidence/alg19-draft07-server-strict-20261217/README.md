# Algorithm 19 draft 07 strict server check — 2026-12-17

Stock NSD 4.10.1 served six Mint-signed algorithm-19 zones on loopback port
15490. Patched Unbound 1.21.0 built with the tightened
`patches/draft07/alg19-unbound-19.patch` listened on loopback port 15491 and
used each zone DS as a trust anchor.

- `draft07.suite.sk8scott.love` returned `NOERROR` with `ad`, and Unbound
  logged `MTL signature (19) - Full Signature Verification SUCCESS!`.
- `draft05.suite.sk8scott.love` returned `SERVFAIL` under the draft 07
  validator.
- `trailing.suite.sk8scott.love` appends one zero octet after the signed
  ladder. The validator returned `SERVFAIL` and logged `Draft 07 signature
  format invalid, signature BOGUS.`
- `flags.suite.sk8scott.love` sets the condensed Flags to `0x0001`. The
  validator returned `SERVFAIL` and logged the format rejection.
- `truncated.suite.sk8scott.love` removes the final octet of a full
  signature. The validator returned `SERVFAIL` and logged the format
  rejection.
- `dedup.suite.sk8scott.love` serves a negative response with the apex NSEC
  RRSIG carrying the signed ladder and the apex SOA RRSIG carrying the
  condensed signature. The query for `nothere.dedup.suite.sk8scott.love SOA`
  returned `NXDOMAIN` with `ad`; Unbound logged full verification for NSEC,
  then `No Full Signature` and condensed verification for SOA.

Both loopback servers were stopped after the queries and ports 15490 and
15491 were closed. No live zone or server changed.

`tests/test-draft07-server.py` runs the six checks and writes the zone,
response, query, log, build and rollback files copied here. `checks.txt`
lists the six passing cases; `rollback.txt` records process shutdown and
closed ports; `SHA256SUMS` covers the files.
