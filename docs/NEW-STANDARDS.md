# Modern standards

The toolkit implements selected new DNS standards alongside DNSSEC algorithms. Wire details for every record type are in `docs/RECORD-COVERAGE.md`.

## Compact denial of existence: RFC 9824

`NXNAME` (type 128) is a meta-type used only in NSEC or NSEC3 type bitmaps to mark a nonexistent name in a Compact Denial of Existence response. It stores no data and is excluded from ordinary zone RDATA.

| Component | Role |
|---|---|
| `Mint --compact-denial QNAME` | Sign a compact response fixture instead of a zone denial chain; add `--nsec3` for the NSEC3 form. |
| `Assay --compact-denial QNAME` | Validate NSEC or NSEC3 compact response rules and report `DENIAL PASS` or `FAIL`. |
| `tools/compact-auth-server.py` | Authoritative responder that serves dynamic NSEC compact NODATA responses and signs each response with the zone ZSK. |
| `fixtures/compact-denial/` | Committed NSEC and NSEC3 fixtures for `nothere.compact.test.`. |
| `tests/test-assay.py`, `tests/test-new-records.py` | Offline fixture checks, tamper checks and wrong-QNAME rejection. |
| `tests/live-nxname-checks.py` | Live checks on `nxname.thirteen.sk8scott.love`. |

Rules checked:

- **NSEC:** one NSEC at the QNAME; next name is the QNAME prefixed with a single zero-octet label (`\000.qname`); bitmap is exactly `RRSIG NSEC NXNAME`; valid RRSIG.
- **NSEC3:** one NSEC3 at the QNAME hash; next hash is hash + 1 modulo 2^160; bitmap is exactly `NXNAME`; hash algorithm 1 and flags 0; valid RRSIG; parameters match `NSEC3PARAM` when present.
- The QNAME must not appear as an existing owner in the fixture.

The live child `nxname.thirteen.sk8scott.love` delegates to the responder and exercises compact NODATA through patched Unbound and public resolvers. The optional EDNS Compact Answers OK flag (Section 5.1 of RFC 9824) is not implemented. The responder uses the NSEC form.

## Delegation synchronisation: CSYNC and DSYNC

| Type | RFC | Format |
|---|---|---|
| `CSYNC` (62) | RFC 7477 | 32-bit SOA serial, 16-bit flags (`immediate` 1, `soaminimum` 2), type bitmap. |
| `DSYNC` (66) | RFC 9859 | 16-bit RRtype (`CDS` or `CSYNC`), 8-bit scheme (`NOTIFY` = 1), 16-bit port, target name. |

`DSYNC` publishes notification endpoints under `_dsync`, for example `*._dsync.example.`. Mint accepts both records, Assay verifies them and `tests/test-new-records.py` checks their wire encoding and malformed input rejection.

## Extensible delegation: DELEG and DELEGPARAM

`DELEG` (temporary IANA type 61440) and `DELEGPARAM` (temporary IANA type 54) follow `draft-ietf-deleg-12`. They share one wire format: a sequence of `DelegInfoKey` and length-value elements with strictly increasing key order.

| Key | Name | Value |
|---:|---|---|
| 0 | `mandatory` | Comma-separated key list; wire values are sorted 16-bit key numbers. |
| 1 | `server-ipv4` | Comma-separated IPv4 list; concatenated 4-octet addresses. |
| 2 | `server-ipv6` | Comma-separated IPv6 list; concatenated 16-octet addresses. |
| 3 | `server-name` | Comma-separated domain names; concatenated uncompressed wire names. |
| 4 | `include-delegparam` | Comma-separated domain names; concatenated uncompressed wire names. |

A non-empty record requires one valid server-information key set: `server-ipv4`, `server-ipv6`, both together, `server-name` or `include-delegparam`. `mandatory` must reference keys present in the same record.

**Status: experimental.** The IANA code points are temporary allocations that expire on 2027-10-16 and the draft remains in the IETF process. Offline signing and verification are implemented; the codec follows the draft examples and `tests/test-new-records.py` checks them. Live DELEG changes are not implemented.

## Post-quantum OpenPGP: RFC 9980 through OPENPGPKEY

RFC 9980 (June 2026) defines post-quantum cryptography for OpenPGP v6 keys: composite ML-DSA+EdDSA signatures, ML-KEM hybrid encryption and SLH-DSA. DNSSEC algorithm guidance is RFC 9904.

DNS integration uses `OPENPGPKEY` (type 61, RFC 7929):

- `fixtures/openpgp-rfc9980/rfc9980-mldsa65-ed25519.pub.asc`: RFC 9980 Appendix A.3.2 public key with ML-DSA-65+Ed25519 primary key (algorithm 30) and ML-KEM-768+X25519 subkey (algorithm 35).
- `fixtures/openpgp-rfc9980/openpgp-rfc9980.signed`: algorithm-19 signed zone carrying the key in `pqc._openpgpkey.openpgp-rfc9980.test.`.
- `tests/test-openpgp-rfc9980.py`: parses OpenPGP packets, checks v6 versions, algorithm IDs, key lengths, fingerprints and issuer fingerprint subpackets, checks exact `OPENPGPKEY` wire bytes and verifies the signed zone with Assay.

The packet checker validates OpenPGP key structure and does not verify OpenPGP self-signatures. DNSSEC authenticates the `OPENPGPKEY` RRset. Live suite zones also publish an Ed25519 key at the RFC 7929 hashed owner and the RFC 9980 key at its hashed owner; `tests/live-application-checks.py` checks both and runs GnuPG DANE retrieval.

## DNSSEC policy gates: GoJoe

`GoJoe` evaluates the IANA columns introduced by RFC 9904 under four profiles: `epp` (draft-jabley-regext-allowable-dnssec-parameters-03 Section 5.2), `signing` (RFC 9904/9905/9906 new DNSKEY/RRSIG/DS output), `validation` (RFC 9904/9905/9906 validator support) and `cds` (RFC 10026 automated CDS/CDNSKEY eligibility). It also checks RFC 9276/RFC 9563 NSEC3 parameters, RFC 8976 ZONEMD parameters and DNSKEY flags, key lengths and protocol fields.

Mint keeps retired output parameters behind `--allow-legacy`: algorithms 5 and 7, DS digest type 1, non-zero NSEC3 iterations and non-empty NSEC3 salt. Current policy sources, profile sets, consumer-software controls and audit commands are in `docs/POLICY-GATES.md`. Private algorithm findings are in `docs/PRIVATE-ALGORITHMS-253-254.md`.

## Operational record additions

LOC, APL, IPSECKEY, HIP, DHCID, EUI48, EUI64, RESINFO and AMTRELAY are accepted by Mint, verified by Assay and checked for wire bytes and malformed input rejection by `tests/test-new-records.py`. Format summaries are in `docs/RECORD-COVERAGE.md`.
