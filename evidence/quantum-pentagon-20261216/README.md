# Quantum Pentagon — 2026-12-16

`quantum-pentagon.postquantum.love` is a public zone signed by algorithms
13, 17, 18, 19 and 23 in one zone: ECDSA P-256, SM2/SM3, ML-DSA-44,
MTL-ML-DSA-44 and GOST R 34.10-2012 256-bit. It is served by BIND 9.21.28 on
lab host (`ns.postquantum.love.`, IPv4 `139.99.227.152`, IPv6
`2402:1f00:8102:100::93f`). The parent `postquantum.love` at Porkbun delegates
it with five DS records.

Mint from this repository (`v0.3.2`, `9a00f8a`) signed the zone with NSEC,
30-day validity, apex and `www` A/AAAA records, and RFC 8976 ZONEMD SIMPLE
SHA-384 and SHA-512. The zone contains 50 RRSIGs, ten for each algorithm.

## Keys and DS

| Algorithm | Mnemonic | KSK tag | ZSK tag |
| --- | --- | --- | --- |
| 13 | ECDSA P-256 | 26098 | 44461 |
| 17 | SM2/SM3 | 20667 | 58716 |
| 18 | ML-DSA-44 | 26092 | 36287 |
| 19 | MTL-ML-DSA-44 | 43329 | 38679 |
| 23 | GOST R 34.10-2012 | 32289 | 52858 |

Mint wrote the native DS set in `quantum-pentagon.postquantum.love.ds`:
digest type 2 (SHA-256) for algorithms 13, 18 and 19, digest type 6 (SM3) for
algorithm 17, and digest type 5 (GOST R 34.11-2012) for algorithm 23.

Porkbun's child DS API rejects digest types 5 and 6 in the parent zone. An
actual create request returns HTTP 400
`CREATE_ERROR_THE_DS_DIGEST_TYPE_MUST_BE_1_SHA1_2_SHA256_OR_4_SHA384` with
the message `Create error: The DS digest type must be 1 (SHA-1), 2 (SHA-256),
or 4 (SHA-384).` The dry-run flag accepts the same content, so the rejection is
recorded from the live create call. `digest-types.txt` records both rejected
requests and the accepted SHA-256 DS requests.

The live parent therefore publishes SHA-256 digest type 2 for all five KSKs.
`parent-ds.txt` shows the five DS records served by Cloudflare `1.1.1.1`.
Both the native Mint DS digests and the five live parent DS digests pass
Assay: `assay-native-ds.txt` and `assay-parent-ds.txt`.

## Verification

- Assay: every RRSIG for algorithms 13, 17, 18, 19 and 23 verifies,
  `--require-algorithms 13,17,18,19,23` passes coverage, denial passes, and
  each of the ten DS digests matches its KSK.
- Chain-ganger: walks root to `.love` to `postquantum.love` to
  `quantum-pentagon.postquantum.love`, matches all five parent DS records to
  child DNSKEY RDATA, and finishes `CHAIN PASS` with all five algorithms
  required. See `chain-ganger.txt`.
- ZonedUp: both apex ZONEMD records validate, SHA-384 and SHA-512. See
  `zonemd.txt`.
- Resolver check: Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`
  and patched Unbound on lab host `<lab-validator>:5357` return NOERROR with AD
  and all five RRSIGs for `www.quantum-pentagon.postquantum.love A +dnssec`.
  The authoritative server returns all five RRSIGs without AD. See
  `resolver-ad.txt` and `dig-www-cloudflare.txt`.

## Files

- `quantum-pentagon.postquantum.love.zone`: unsigned zone input.
- `quantum-pentagon.postquantum.love.signed`: Mint-signed zone.
- `quantum-pentagon.postquantum.love.ds`: native Mint DS records.
- `parent-ds.txt`: live DS RRset served by the parent.
- `digest-types.txt`: Porkbun child DS digest-type observations and requests.
- `porkbun-records.json`: parent-zone records for the delegation.
- `dnskey-authoritative.txt`: apex DNSKEY RRset and RRSIGs from lab host.
- `dig-www-cloudflare.txt`: full answer and five RRSIGs from Cloudflare.
- `resolver-ad.txt`: resolver AD and RRSIG algorithm summary.
- `assay-native-ds.txt`, `assay-parent-ds.txt`: Assay output for each DS set.
- `chain-ganger.txt`: full live chain verification.
- `zonemd.txt`: ZonedUp verification.
- `captured-at.txt`: capture time in UTC and love time.
