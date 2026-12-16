# Modern standards and new record types

The toolkit tracks selected new DNS standards alongside DNSSEC algorithm work.
This page lists the new record support, its status and the boundaries of what
the offline tools verify.

## Compact denial of existence — RFC 9824

`NXNAME` (type 128) is a **meta-type** used only inside NSEC or NSEC3 type
bitmaps to signal a nonexistent name in a Compact Denial of Existence
response. It is not stored as an ordinary RR in a signed zone.

| Component | Support |
|---|---|
| `dns_rdata.py` | Type code 128 in the type bitmap; excluded from ordinary RDATA input. |
| `mint/sign-mtl19.py` | `--compact-denial QNAME` produces a signed response fixture instead of a zone NSEC chain; add `--nsec3` for the NSEC3 form. |
| `assay/verify-mtl19.py` | `--compact-denial QNAME` validates NSEC/NSEC3 compact rules and prints `DENIAL PASS/FAIL`. |
| Fixtures | `mint/compact-fixtures/`; tests in `assay/test-verifier.py` and `tests/test-new-records.py`. |

Rules checked:

- **NSEC:** one NSEC at the QNAME; next name is the QNAME prefixed with a
  one-octet zero label (`\000.qname`); bitmap is exactly `RRSIG NSEC NXNAME`;
  valid RRSIG.
- **NSEC3:** one NSEC3 at the QNAME hash; next hash is hash + 1 modulo 2^160;
  bitmap is exactly `NXNAME`; hash algorithm 1 and flags 0; valid RRSIG;
  parameters match `NSEC3PARAM` when present.
- The QNAME must not appear as an existing owner in the fixture.

The repository covers signing and verification of compact-denial response
fixtures and `mint/compact-auth-server.py` serves dynamic NSEC compact NODATA
responses with a zone ZSK. The live child `nxname.thirteen.sk8scott.love`
exercises the responder through patched Unbound and public resolvers. The
optional EDNS Compact Answers OK flag (Section 5.1 of RFC 9824) is not
implemented.

## Delegation synchronisation — CSYNC, DSYNC

| Type | RFC | Format |
|---|---|---|
| `CSYNC` (62) | RFC 7477 | 32-bit SOA serial, 16-bit flags (`immediate` 1, `soaminimum` 2), Type Bit Map. |
| `DSYNC` (66) | RFC 9859 | 16-bit RRtype (`CDS` or `CSYNC`), 8-bit scheme (`NOTIFY` = 1), 16-bit port, target name. |

`DSYNC` publishes notification endpoints under `_dsync` (for example
`*._dsync.example.`). Both records are accepted by Mint, verified by Assay and
covered by exact wire checks in `tests/test-new-records.py`.

## Extensible delegation — DELEG and DELEGPARAM

`DELEG` (IANA temporary type 61440) and `DELEGPARAM` (IANA temporary type 54)
follow `draft-ietf-deleg-12`. They share one wire format: a sequence of
`DelegInfoKey`/length/value elements with strictly increasing key order.

| Key | Name | Value |
|---:|---|---|
| 0 | `mandatory` | comma-separated key list; wire values are sorted 16-bit key numbers |
| 1 | `server-ipv4` | comma-separated IPv4 list; concatenated 4-octet addresses |
| 2 | `server-ipv6` | comma-separated IPv6 list; concatenated 16-octet addresses |
| 3 | `server-name` | comma-separated domain names; concatenated uncompressed wire names |
| 4 | `include-delegparam` | comma-separated domain names; concatenated uncompressed wire names |

A non-empty record must carry one valid server-information key set:
`server-ipv4`, `server-ipv6`, both together, `server-name` or
`include-delegparam`. `mandatory` must reference keys present in the same
record.

**Status: experimental.** The IANA code points are temporary allocations that
expire on 2027-10-16, and the draft is still in the IETF process. Offline
signing and verification are implemented; live delegation changes are not.
The wire implementation follows the draft examples and is checked by
`tests/test-new-records.py`.

## Post-quantum OpenPGP — RFC 9980 through OPENPGPKEY

RFC 9980 (June 2026) specifies post-quantum cryptography for OpenPGP v6 keys:
composite ML-DSA+EdDSA signatures and ML-KEM hybrid encryption plus SLH-DSA.
It is an OpenPGP standard; DNSSEC algorithm guidance is RFC 9904.

The DNS integration is through `OPENPGPKEY` (type 61, RFC 7929):

- `mint/openpgp-rfc9980/rfc9980-mldsa65-ed25519.pub.asc` — RFC 9980
  Appendix A.3.2 public key (ML-DSA-65+Ed25519 primary key, algorithm 30;
  ML-KEM-768+X25519 subkey, algorithm 35).
- `mint/openpgp-rfc9980/openpgp-rfc9980.signed` — algorithm-19 signed zone
  carrying the key in `pqc._openpgpkey.openpgp-rfc9980.test.`.
- `tests/test-openpgp-rfc9980.py` — parses OpenPGP packets, checks v6
  versions, algorithm IDs, key lengths, fingerprints and issuer fingerprint
  subpackets, checks exact `OPENPGPKEY` wire bytes and verifies the signed
  zone with Assay.

The packet checker validates OpenPGP key structure; it does not perform
OpenPGP cryptographic self-signature verification. DNSSEC authenticates the
`OPENPGPKEY` RRset; OpenPGP signature validation remains application-layer.

## Operational record additions

| Type | RFC | Wire summary |
|---|---|---|
| `LOC` (29) | RFC 1876 | version, size, horizontal/vertical precision, WGS-84 latitude/longitude/altitude; presentation parser applies RFC defaults. |
| `APL` (42) | RFC 3123 | AFI, prefix length, negation bit, address length and truncated address bytes; trailing zero octets omitted. |
| `IPSECKEY` (45) | RFC 4025 | precedence, gateway type, algorithm, gateway (none/IPv4/IPv6/name) and optional base64 public key. |
| `HIP` (55) | RFC 8005 | HIT length, PK algorithm, PK length, HIT, public key and optional rendezvous names. |
| `DHCID` (49) | RFC 4701 | base64 RDATA containing identifier type, digest type (1 = SHA-256) and 32-octet digest. |
| `EUI48` (108), `EUI64` (109) | RFC 7043 | 6- or 8-octet hardware address in hyphen-separated hex presentation. |
| `RESINFO` (261) | RFC 9606 | key/value character-strings such as `qnamemin`, `exterr=15-17` and `infourl=https://...`. |
| `AMTRELAY` (260) | RFC 8777 | precedence, D-bit/type byte and relay (none/IPv4/IPv6/name). |

All are accepted by Mint, verified by Assay and checked for exact wire bytes
and malformed-input rejection by `tests/test-new-records.py`.
