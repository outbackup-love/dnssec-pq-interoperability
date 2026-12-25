# Unbound rebuild, documentation and live hard test — 2026-12-25

Rebuilt the algorithm-19 MTL draft-07 Unbound validator branch on NLnetLabs
`master` `e1a99ed4` (2026-12-23), added the upstream documentation footprint,
built on the lab host and on Kenzie, and re-proved the public deployment.

## Source

- Base: NLnetLabs/unbound `master` `e1a99ed4`, including five CVE unit tests
  and the remote-control interface fix since `590098ff`.
- Branch `alg19-mtl-rebuilt` (`<workspace>/agents/scratch/alg19/unbound-nlnetlabs`):
  `8c2974f3`, `5e2792dd`, `25fc90cd`, `bae3897f`, `d6d20844` (rebased code
  commits) and `74ea8aca` `- Document algorithm-19 MTL options, statistics and flush_ladder.`
- Documentation added in the authors' footprint: `doc/Changelog`,
  `doc/example.conf.in`, `doc/unbound.conf.rst` (`ladder-cache-size`,
  `ladder-cache-slabs`, `enable-edns-sigtag-mtl`), `doc/unbound-control.rst`
  (`flush_ladder`, `mem.cache.ladder`, twelve `mtl.*` counters).
- NLnetLabs/unbound PR #1590 remains a disclosed draft; the rebuilt branch is local.

## Build and tests

- MTL 1.3.3 branch `alg19-cshake-sp800-185` (`5ca798d`), local install prefix.
- Lab host: `./configure --enable-pqc-algo-ml-dsa --enable-pqc-algo-mtl-mode`,
  `make test` RC 0, 498 OK lines, "test MTL Ladder Cache functions" and
  "test post-quantum DNSSEC functions", `test OK`.
- Kenzie clean build (OpenSSL 4.0.4, MTL 1.3.3 stage): `make unittest` and
  `./unittest` RC 0.
- Lab loopback live: draft07, nineteen, ietf.org `ad`; `mtl.ladder.full=5`,
  `mtl.ladder.cached=1`, `mtl.proof.verify=5`, `mem.cache.ladder=78248`;
  `flush_ladder` ok.

## Deployment (Kenzie)

- Previous binary sha256 `c8dca199c78aabb464764e89962964fee58e7a4fee2fcd2dd3494b28f2b00dc2`.
- New binary sha256 `ec15374da6ab8cc047de98f0be173f7da426f8ac29a64a4bd55a31284aa41cf2`.
- `alg19-unbound` restarted 2026-12-25 21:47:46 +12, active.

## Live hard test (off-host, 148.113.58.240 TCP 5357)

- Sequential: 30 each on draft07, nineteen, 9teen-bind, ietf.org — 150/150
  `NOERROR ad`.
- Concurrent 6-worker rounds of 60: 60, 59 (one TCP EOF), 60, 60, 60, 60 —
  359/360.
- Control, same pattern to Quad9 9.9.9.9:53 — 60/60.
- Expected results: pre-draft-07 algorithm-19 zones (`3teen-9teen`,
  `8teen-9teen`, `quanta-classic`, `quantum-pentagon` at postquantum.love)
  return `SERVFAIL`; `google.com` is unsigned, so no `ad`.
- UDP: no firewall issue. Unbound answers external UDP with `TC`
  (`qr tc rd ra ad`, 53 bytes) because the algorithm-19 RRSIG exceeds the
  1,232-byte EDNS buffer; clients retry over TCP.
- algorithm-apostle.com (apex DNSKEY and RRSIG sets carry algorithms 18 and 19)
  and zone-zealot.net (13, 18 and 19), the algorithm 19 roots, answer
  `NOERROR ad` for SOA and NS through the patched validator.

## Upstream activity, 2026-12-11 to 2026-12-25

- NLnetLabs/unbound: nine commits by Yorgos Thessalonikefs — #1579 auth-zone
  url HTTP/1.0 status (Dec 14), #1581 tls-service-key message (Dec 16), five
  CVE unit tests and the remote-control interface fix (Dec 23). No new
  release; no post-quantum or algorithm work; PR #1590 draft, no comments.
- verisign/MTL v1.3.3 merged 2026-12-18 (draft 07 and sigtag-ext-02); the
  cSHAKE PR #15 is open since 2026-12-15.
